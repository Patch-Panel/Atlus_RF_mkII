/*
 * AtlasRF node firmware v1.0  (Wokwi, ESP32-S3 DevKitC-1)
 *
 * Secure off-grid mesh node: AES-128-GCM encrypted binary packets, managed
 * flooding (TTL + dedupe + relay jitter), GPS beacons, SOS alerts, TFT menu,
 * SD logging, battery monitor, status LEDs and buzzer.
 *
 * The radio is swappable behind the Radio interface:
 *   USE_MQTT_RADIO 1 -> 4-node simulation through mesh_bridge.py (MQTT)
 *   USE_MQTT_RADIO 0 -> standalone mock radio (use !inject to fake neighbours)
 * On real hardware, replace the radio class with an SX1262 one.
 *
 * Change only MY_ID per Wokwi copy (1..4 = nodes A..D on the bridge).
 */

// ---------- build options ----------
#define MY_ID           1
#define USE_MQTT_RADIO  1
#define NETWORK_ROOT    "atlasrf-ayush-2026-x83k"   // must match: mesh_bridge.py --root <same string>
#define MQTT_HOST       "broker.hivemq.com"
#define MQTT_PORT       1883

#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <TinyGPSPlus.h>
#include <SD.h>
#include <esp_system.h>
#include "mbedtls/gcm.h"
#if USE_MQTT_RADIO
#include <WiFi.h>
#include <PubSubClient.h>
#endif

// ---------- pins ----------
#define TFT_CS   10
#define TFT_DC   9
#define TFT_RST  8
#define SD_CS    14

#define BTN_UP    4
#define BTN_DOWN  5
#define BTN_SEL   6
#define BTN_SOS   7

#define GPS_RX   16   // ESP32 receives here (GPS TX)
#define GPS_TX   17

#define LED_GREEN  15
#define LED_RED    18
#define BUZZER_PIN 21
#define BAT_PIN    1   // potentiometer in Wokwi; on real hardware use a voltage divider

// ---------- protocol ----------
#define BROADCAST     0xFF
#define DEFAULT_TTL   3
#define T_MSG 1
#define T_GPS 2
#define T_SOS 3
#define BEACON_MS     15000UL
#define NODE_LOST_MS  45000UL

Adafruit_ILI9341 tft(TFT_CS, TFT_DC, TFT_RST);
TinyGPSPlus gps;
mbedtls_gcm_context gcm;

// ---------- types: keep ALL of these above the first function ----------
struct Button { uint8_t pin; bool last; unsigned long t; };
struct Header { uint8_t type, src, dst; uint16_t id; uint8_t ttl, hop; };
struct NodeInfo { bool used; uint8_t id; bool hasPos; float lat, lon; int bat; unsigned long seen; uint8_t hops; };
struct Seen { uint8_t src; uint16_t id; };
struct RelaySlot { uint8_t buf[255]; size_t n; unsigned long due; bool used; };
struct Stats { int tx, rx, relayed, dupes, bad; };

// ---------- radio interface ----------
class Radio {
public:
  virtual ~Radio() {}
  virtual void begin(uint8_t myId) {}
  virtual void poll() {}
  virtual bool online() { return true; }
  virtual const char* name() = 0;
  virtual bool send(const uint8_t* d, size_t n) = 0;
  virtual int receive(uint8_t* buf, size_t max) = 0;
  virtual bool inject(const uint8_t* d, size_t n, unsigned long delayMs) = 0;
};

// shared receive queue for both radio implementations
class QueuedRadio : public Radio {
public:
  int receive(uint8_t* buf, size_t max) override {
    for (int i = 0; i < QN; i++) {
      if (q[i].used && millis() >= q[i].due && q[i].n <= max) {
        memcpy(buf, q[i].d, q[i].n);
        q[i].used = false;
        return (int)q[i].n;
      }
    }
    return 0;
  }
  bool inject(const uint8_t* d, size_t n, unsigned long delayMs) override { return push(d, n, delayMs); }
protected:
  bool push(const uint8_t* d, size_t n, unsigned long delayMs) {
    if (n > 255) return false;
    for (int i = 0; i < QN; i++) {
      if (!q[i].used) {
        memcpy(q[i].d, d, n);
        q[i].n = n;
        q[i].due = millis() + delayMs;
        q[i].used = true;
        return true;
      }
    }
    return false;
  }
private:
  static const int QN = 8;
  struct Slot { uint8_t d[255]; size_t n; unsigned long due; bool used; };
  Slot q[QN] = {};
};

// standalone mock: transmissions just print; neighbours come from !inject
class MockRadio : public QueuedRadio {
public:
  const char* name() override { return "mock"; }
  bool send(const uint8_t* d, size_t n) override {
    Serial.printf("[air] %u bytes broadcast (mock)\n", (unsigned)n);
    return true;
  }
};

#if USE_MQTT_RADIO
// Virtual radio: carries the binary packet, hex-encoded inside a small JSON
// envelope, to mesh_bridge.py over MQTT. The envelope exists only for the bridge.
class MqttRadio : public QueuedRadio {
public:
  const char* name() override { return "mqtt-sim"; }
  bool online() override { return mqtt.connected(); }

  void begin(uint8_t myId) override {
    letter = (char)('A' + myId - 1);
    snprintf(txTopic, sizeof txTopic, "%s/air/tx", NETWORK_ROOT);
    snprintf(rxTopic, sizeof rxTopic, "%s/air/rx/%c", NETWORK_ROOT, letter);
    mqtt.setServer(MQTT_HOST, MQTT_PORT);
    mqtt.setBufferSize(1024);
    mqtt.setSocketTimeout(3);
    mqtt.setKeepAlive(600);
    mqtt.setCallback([this](char*, uint8_t* p, unsigned int len) { onMessage(p, len); });
  }

  void poll() override {
    if (WiFi.status() != WL_CONNECTED) {
      if (!wifiStarted) {
        wifiStarted = true;
        WiFi.mode(WIFI_STA);
        WiFi.begin("Wokwi-GUEST", "", 6);
        Serial.println("[WIFI] connecting...");
      }
      return;
    }
    if (!mqtt.connected()) {
      if (lastTry && millis() - lastTry < 5000) return;
      lastTry = millis();
      char cid[32];
      snprintf(cid, sizeof cid, "atlas-%c-%08lx", letter, (unsigned long)esp_random());
      if (mqtt.connect(cid)) {
        mqtt.subscribe(rxTopic, 0);
        Serial.printf("[MQTT] connected, listening on %s\n", rxTopic);
      } else {
        Serial.printf("[MQTT] connect failed, state=%d\n", mqtt.state());
      }
      return;
    }
    mqtt.loop();
  }

  bool send(const uint8_t* d, size_t n) override {
    if (!mqtt.connected()) { Serial.println("[radio] offline - packet not sent"); return false; }
    if (n < 7 || n > 255) return false;
    // d[1] = original source id; the bridge wants it as a letter
    char srcL = (d[1] >= 1 && d[1] <= 4) ? (char)('A' + d[1] - 1) : letter;
    static char buf[1024];
    static const char HEXC[] = "0123456789abcdef";
    int off = snprintf(buf, sizeof buf, "{\"src\":\"%c\",\"prev\":\"%c\",\"id\":\"%c-%u\",\"p\":\"",
                       srcL, letter, srcL, (unsigned)(((unsigned)d[3] << 8) | d[4]));
    for (size_t i = 0; i < n; i++) {
      buf[off++] = HEXC[d[i] >> 4];
      buf[off++] = HEXC[d[i] & 0x0F];
    }
    buf[off++] = '"';
    buf[off++] = '}';
    bool ok = mqtt.publish(txTopic, (const uint8_t*)buf, off, false);
    if (ok) Serial.printf("[air] %u bytes sent to bridge\n", (unsigned)n);
    return ok;
  }

private:
  WiFiClient wifi;
  PubSubClient mqtt{wifi};
  char letter = 'A';
  char txTopic[64], rxTopic[64];
  bool wifiStarted = false;
  unsigned long lastTry = 0;

  static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  }

  // pull the hex out of {"...","p":"<hex>"} without a JSON library
  void onMessage(const uint8_t* p, unsigned int len) {
    static const char key[] = "\"p\":\"";
    const unsigned int kl = sizeof(key) - 1;
    unsigned int i = 0;
    bool found = false;
    for (; i + kl <= len; i++) {
      if (memcmp(p + i, key, kl) == 0) { found = true; break; }
    }
    if (!found) return;
    i += kl;
    uint8_t pkt[255];
    size_t n = 0;
    while (i + 1 < len && n < 255) {
      int hi = hexVal((char)p[i]), lo = hexVal((char)p[i + 1]);
      if (hi < 0 || lo < 0) break;
      pkt[n++] = (uint8_t)((hi << 4) | lo);
      i += 2;
    }
    if (n) push(pkt, n, 0);
  }
};
MqttRadio theRadio;
#else
MockRadio theRadio;
#endif
Radio& radio = theRadio;

// ---------- globals ----------
const uint8_t AES_KEY[16] = {0x41,0x74,0x6C,0x61,0x73,0x52,0x46,0x2D,
                             0x64,0x65,0x6D,0x6F,0x4B,0x65,0x79,0x21};  // DEMO KEY - never ship a key in firmware
const size_t HDR = 7;   // type, src, dst, id(2), ttl, hop

const char* items[] = {"Messages", "GPS", "Nodes", "Settings"};
const int NUM_ITEMS = 4;
const int MSG_ITEM = 0, GPS_ITEM = 1, NODE_ITEM = 2, SET_ITEM = 3;
int selected = 0;

enum Screen { MENU, DETAIL, SOS };
Screen screen = MENU;
uint8_t sosFrom = 0;
bool alertActive = false;
int sosRepeatsLeft = 0;
unsigned long nextSosAt = 0, lastAlarm = 0;

Button bUp  = {BTN_UP,   HIGH, 0};
Button bDn  = {BTN_DOWN, HIGH, 0};
Button bSel = {BTN_SEL,  HIGH, 0};
Button bSos = {BTN_SOS,  HIGH, 0};

NodeInfo nodes[8] = {};
Seen seen[32] = {};
int seenIdx = 0;
RelaySlot relayQ[4] = {};
Stats stats = {};
uint16_t nextId = 0;
uint8_t noncePrefix[8];
uint32_t nonceCounter = 0;
int battPct = 100;

unsigned long lastGpsDraw = 0, lastGpsLog = 0, lastBeacon = 0, lastRefresh = 0, lastBatt = 0, lastHdr = 0;
bool sdOk = false;
bool logDirty = false;
const char* LOG_FILE = "/atlas_log.csv";
const char* MSG_FILE = "/messages.csv";

// test-packet state (!inject / !dup / !tamper)
uint8_t lastInj[255];
size_t lastInjN = 0;
uint16_t injId = 100;
bool tamperNext = false;

// ---------- small helpers ----------
bool pressed(Button &b) {
  bool now = digitalRead(b.pin);
  if (now != b.last && millis() - b.t > 30) {
    b.t = millis();
    b.last = now;
    if (now == LOW) return true;
  }
  return false;
}

void beep(unsigned int hz, unsigned long ms) { tone(BUZZER_PIN, hz, ms); }

int readBattery() {
  int raw = analogRead(BAT_PIN);   // 12-bit on the ESP32-S3
  return constrain(map(raw, 0, 4095, 0, 100), 0, 100);
}

void logEvent(const char* file, const char* type, const char* text) {
  if (!sdOk) return;
  File f = SD.open(file, FILE_APPEND);
  if (!f) { Serial.println("log open failed"); return; }
  f.printf("%lu,%s,%s\n", millis() / 1000, type, text);
  f.close();
  if (strcmp(file, MSG_FILE) == 0) logDirty = true;
}

void printHex(const uint8_t* d, size_t n) {
  for (size_t i = 0; i < n; i++) Serial.printf("%02X", d[i]);
  Serial.println();
}

// ---------- packet build / open ----------
// wire layout: [type][src][dst][id hi][id lo][ttl][hop][IV 12][ciphertext][tag 16]
// authenticated (AAD): first 5 bytes. ttl/hop are NOT authenticated so relays can edit them.
// IV = 8 random bytes chosen at boot + 32-bit counter, so it is never reused.
size_t buildPacket(uint8_t type, uint8_t src, uint8_t dst, uint16_t id, uint8_t ttl, uint8_t hop,
                   const uint8_t* pt, size_t len, uint8_t* pkt) {
  pkt[0] = type; pkt[1] = src; pkt[2] = dst;
  pkt[3] = id >> 8; pkt[4] = id & 0xFF;
  pkt[5] = ttl; pkt[6] = hop;
  uint8_t* iv = pkt + HDR;
  uint32_t c = ++nonceCounter;
  memcpy(iv, noncePrefix, 8);
  iv[8] = c >> 24; iv[9] = c >> 16; iv[10] = c >> 8; iv[11] = c;
  uint8_t* ct = iv + 12;
  uint8_t* tag = ct + len;
  mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len, iv, 12, pkt, 5, pt, ct, 16, tag);
  return HDR + 12 + len + 16;
}

int openPacket(const uint8_t* pkt, size_t n, Header& h, uint8_t* out) {
  if (n < HDR + 28) return -1;
  size_t len = n - HDR - 28;
  const uint8_t* iv = pkt + HDR;
  const uint8_t* ct = iv + 12;
  const uint8_t* tag = ct + len;
  int rc = mbedtls_gcm_auth_decrypt(&gcm, len, iv, 12, pkt, 5, tag, 16, ct, out);
  if (rc != 0) return -1;
  out[len] = 0;
  h.type = pkt[0]; h.src = pkt[1]; h.dst = pkt[2];
  h.id = ((uint16_t)pkt[3] << 8) | pkt[4];
  h.ttl = pkt[5]; h.hop = pkt[6];
  return (int)len;
}

// ---------- dedupe + node table ----------
bool seenBefore(uint8_t src, uint16_t id) {
  for (int i = 0; i < 32; i++) if (seen[i].src == src && seen[i].id == id) return true;
  return false;
}

void markSeen(uint8_t src, uint16_t id) {
  seen[seenIdx].src = src;
  seen[seenIdx].id = id;
  seenIdx = (seenIdx + 1) % 32;
}

NodeInfo* nodeFor(uint8_t id) {
  for (int i = 0; i < 8; i++) if (nodes[i].used && nodes[i].id == id) return &nodes[i];
  for (int i = 0; i < 8; i++) {
    if (!nodes[i].used) {
      nodes[i].used = true;
      nodes[i].id = id;
      nodes[i].hasPos = false;
      nodes[i].bat = -1;
      nodes[i].seen = millis();
      return &nodes[i];
    }
  }
  return nullptr;
}

// payload format for beacons and SOS: "lat,lon,bat%"  (lat/lon are "-" when there is no fix)
void makePosPayload(char* b, size_t n) {
  if (gps.location.isValid()) snprintf(b, n, "%.5f,%.5f,%d", gps.location.lat(), gps.location.lng(), battPct);
  else snprintf(b, n, "-,-,%d", battPct);
}

void applyPosition(NodeInfo* nd, const char* text) {
  if (!nd) return;
  char a[16], b[16];
  int bat = -1;
  if (sscanf(text, "%15[^,],%15[^,],%d", a, b, &bat) >= 2) {
    if (strcmp(a, "-") != 0) { nd->hasPos = true; nd->lat = atof(a); nd->lon = atof(b); }
    else nd->hasPos = false;
    if (bat >= 0) nd->bat = bat;
  }
}

// ---------- drawing ----------
void line(int y, uint16_t color, const char* text) {
  tft.setTextColor(color, ILI9341_BLACK);
  tft.setCursor(10, y);
  tft.print(text);
}

void drawHeaderStatus() {
  tft.fillRect(180, 0, 140, 30, ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setTextColor(battPct < 20 ? ILI9341_RED : ILI9341_GREEN);
  tft.setCursor(200, 8);
  tft.print(battPct);
  tft.print("%");
  tft.fillCircle(300, 15, 6, radio.online() ? ILI9341_GREEN : ILI9341_RED);
}

void drawMenu() {
  tft.fillScreen(ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setTextColor(ILI9341_YELLOW);
  tft.setCursor(10, 8);
  tft.print("AtlasRF N");
  tft.print(MY_ID);
  drawHeaderStatus();
  for (int i = 0; i < NUM_ITEMS; i++) {
    int y = 50 + i * 30;
    if (i == selected) {
      tft.fillRect(0, y - 4, 320, 26, ILI9341_BLUE);
      tft.setTextColor(ILI9341_WHITE);
    } else {
      tft.setTextColor(ILI9341_LIGHTGREY);
    }
    tft.setCursor(14, y);
    tft.print(items[i]);
  }
}

void drawFileLines(const char* path) {
  if (!sdOk) { line(50, ILI9341_ORANGE, "SD not available"); return; }
  File f = SD.open(path);
  if (!f) { line(50, ILI9341_LIGHTGREY, "No messages yet"); return; }

  const int N = 8;
  String buf[N];
  int count = 0;
  while (f.available()) {
    String s = f.readStringUntil('\n');
    s.trim();
    if (s.length()) { buf[count % N] = s; count++; }
  }
  f.close();

  int start = count > N ? count - N : 0;
  tft.setTextSize(1);
  int y = 45;
  for (int i = start; i < count; i++) {
    const String& s = buf[i % N];
    uint16_t c = ILI9341_WHITE;
    if (s.indexOf(",BAD,") > 0) c = ILI9341_RED;
    else if (s.indexOf(",RLY,") > 0) c = ILI9341_CYAN;
    else if (s.indexOf(",TX,") > 0) c = ILI9341_GREEN;
    tft.setTextColor(c);
    tft.setCursor(10, y);
    tft.print(s.substring(0, 52));
    y += 14;
  }
  tft.setTextSize(2);
}

void updateNodes() {
  tft.setTextSize(1);
  char buf[80], row[80], pos[28], bat[8];
  int r = 0;
  for (int i = 0; i < 8; i++) {
    if (!nodes[i].used) continue;
    unsigned long ageMs = millis() - nodes[i].seen;
    bool lost = ageMs > NODE_LOST_MS;
    if (nodes[i].hasPos) snprintf(pos, sizeof pos, "%.4f %.4f", nodes[i].lat, nodes[i].lon);
    else snprintf(pos, sizeof pos, "no position");
    if (nodes[i].bat >= 0) snprintf(bat, sizeof bat, "%d%%", nodes[i].bat);
    else snprintf(bat, sizeof bat, "--");
    snprintf(buf, sizeof buf, "N%u  %s  bat %s  %lus  h%u%s", nodes[i].id, pos, bat, ageMs / 1000, nodes[i].hops, lost ? "  LOST" : "");
    snprintf(row, sizeof row, "%-52s", buf);
    line(45 + r * 16, lost ? ILI9341_RED : ILI9341_WHITE, row);
    r++;
  }
  if (r == 0) line(45, ILI9341_LIGHTGREY, "No nodes heard yet                                  ");
  tft.setTextSize(2);
}

void drawSettings() {
  char buf[40];
  line(45, sdOk ? ILI9341_GREEN : ILI9341_ORANGE, sdOk ? "SD: OK          " : "SD: FAIL        ");
  snprintf(buf, sizeof buf, "Node %d  BAT %d%%   ", MY_ID, battPct);
  line(75, battPct < 20 ? ILI9341_RED : ILI9341_WHITE, buf);
  snprintf(buf, sizeof buf, "Radio: %s %s   ", radio.name(), radio.online() ? "OK" : "OFFLINE");
  line(105, radio.online() ? ILI9341_GREEN : ILI9341_ORANGE, buf);
  snprintf(buf, sizeof buf, "TX:%d RX:%d      ", stats.tx, stats.rx);
  line(135, ILI9341_WHITE, buf);
  snprintf(buf, sizeof buf, "RLY:%d DUP:%d BAD:%d   ", stats.relayed, stats.dupes, stats.bad);
  line(165, ILI9341_WHITE, buf);
}

void drawDetail() {
  tft.fillScreen(ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setTextColor(ILI9341_WHITE);
  tft.setCursor(10, 10);
  tft.println(items[selected]);
  tft.setCursor(10, 210);
  tft.setTextColor(ILI9341_LIGHTGREY);
  tft.println("SEL = back");

  if (selected == MSG_ITEM) drawFileLines(MSG_FILE);
  else if (selected == NODE_ITEM) updateNodes();
  else if (selected == SET_ITEM) drawSettings();
}

void updateGps() {
  char buf[32];
  bool fix = gps.location.isValid();

  line(45, fix ? ILI9341_GREEN : ILI9341_ORANGE, fix ? "Status: FIX      " : "Status: NO FIX   ");
  if (fix) {
    snprintf(buf, sizeof buf, "Lat: %.6f   ", gps.location.lat());
    line(75, ILI9341_WHITE, buf);
    snprintf(buf, sizeof buf, "Lon: %.6f   ", gps.location.lng());
    line(105, ILI9341_WHITE, buf);
  } else {
    line(75, ILI9341_DARKGREY, "Lat: --          ");
    line(105, ILI9341_DARKGREY, "Lon: --          ");
  }
  snprintf(buf, sizeof buf, "Sats: %d   ", gps.satellites.isValid() ? (int)gps.satellites.value() : 0);
  line(135, ILI9341_WHITE, buf);
  if (gps.time.isValid()) {
    snprintf(buf, sizeof buf, "UTC: %02d:%02d:%02d ", gps.time.hour(), gps.time.minute(), gps.time.second());
    line(165, ILI9341_WHITE, buf);
  } else {
    line(165, ILI9341_DARKGREY, "UTC: --         ");
  }
}

void drawSOS() {
  tft.fillScreen(ILI9341_RED);
  tft.setTextColor(ILI9341_WHITE);
  tft.setTextSize(4);
  tft.setCursor(60, 15);
  tft.println("SOS");
  tft.setTextSize(2);
  tft.setCursor(10, 75);
  if (sosFrom) {
    char buf[32];
    tft.print("from node ");
    tft.println(sosFrom);
    NodeInfo* nd = nodeFor(sosFrom);
    if (nd && nd->hasPos) {
      snprintf(buf, sizeof buf, "Lat: %.5f", nd->lat);
      tft.setCursor(10, 105); tft.print(buf);
      snprintf(buf, sizeof buf, "Lon: %.5f", nd->lon);
      tft.setCursor(10, 130); tft.print(buf);
    } else {
      tft.setCursor(10, 105); tft.print("position unknown");
    }
    if (nd && nd->bat >= 0) {
      snprintf(buf, sizeof buf, "Bat: %d%%", nd->bat);
      tft.setCursor(10, 155); tft.print(buf);
    }
  } else {
    tft.println("sent by you");
    tft.setCursor(10, 105);
    tft.print("repeating x3");
  }
  tft.setCursor(10, 210);
  tft.print("SEL = cancel");
}

void draw() {
  if (screen == MENU) drawMenu();
  else if (screen == DETAIL) drawDetail();
  else drawSOS();
}

// ---------- sending ----------
bool transmit(uint8_t type, uint8_t dst, const char* payload, bool verbose) {
  uint8_t pkt[255];
  size_t len = strlen(payload);
  if (len > 100) len = 100;
  uint16_t id = nextId++;
  size_t n = buildPacket(type, MY_ID, dst, id, DEFAULT_TTL, 0, (const uint8_t*)payload, len, pkt);
  if (!radio.send(pkt, n)) return false;
  stats.tx++;
  Serial.printf("TX type=%u dst=%u id=%u ttl=%u (%u bytes)\n", type, dst, id, DEFAULT_TTL, (unsigned)n);
  if (verbose) {
    Serial.print("  plaintext: "); Serial.println(payload);
    Serial.print("  on the air: "); printHex(pkt, n);
  }
  return true;
}

void sendChat(String s) {
  uint8_t dst = BROADCAST;
  if (s.startsWith("@")) {
    int sp = s.indexOf(' ');
    if (sp > 1) { dst = (uint8_t)s.substring(1, sp).toInt(); s = s.substring(sp + 1); }
  }
  s.trim();
  if (!s.length()) return;
  if (s.length() > 100) s = s.substring(0, 100);
  if (transmit(T_MSG, dst, s.c_str(), true)) {
    beep(1100, 80);
    String to = (dst == BROADCAST) ? String("all") : String("N") + String(dst);
    String l = String("me>") + to + ": " + s;
    logEvent(MSG_FILE, "TX", l.c_str());
  }
}

void sendSosNow() {
  char b[40];
  makePosPayload(b, sizeof b);
  transmit(T_SOS, BROADCAST, b, false);
}

void triggerSos() {
  sosFrom = 0;
  screen = SOS;
  alertActive = true;
  sendSosNow();
  sosRepeatsLeft = 2;               // no ACKs yet, so repeat the alert twice for reliability
  nextSosAt = millis() + 3000;
  beep(1500, 250);
  logEvent(MSG_FILE, "TX", "me>all: SOS");
  logEvent(LOG_FILE, "SOS", "button pressed");
  Serial.println("SOS sent (2 repeats follow)");
}

void processSosRepeats() {
  if (sosRepeatsLeft > 0 && millis() >= nextSosAt) {
    sendSosNow();
    sosRepeatsLeft--;
    nextSosAt = millis() + 3000;
  }
}

void clearAlert() {
  alertActive = false;
  sosFrom = 0;
  sosRepeatsLeft = 0;
  noTone(BUZZER_PIN);
}

// ---------- relaying ----------
void scheduleRelay(const uint8_t* pkt, size_t n, const Header& h) {
  for (int i = 0; i < 4; i++) {
    if (!relayQ[i].used) {
      memcpy(relayQ[i].buf, pkt, n);
      relayQ[i].buf[5] = h.ttl - 1;
      relayQ[i].buf[6] = h.hop + 1;
      relayQ[i].n = n;
      unsigned long jitter = 100 + (esp_random() % 500);   // avoids neighbours colliding on air
      relayQ[i].due = millis() + jitter;
      relayQ[i].used = true;
      String to = (h.dst == BROADCAST) ? String("all") : String("N") + String(h.dst);
      Serial.printf("RELAY N%u>%s ttl %u->%u in %lu ms\n", h.src, to.c_str(), h.ttl, h.ttl - 1, jitter);
      String l = String("N") + String(h.src) + ">" + to + " ttl" + String(h.ttl - 1);
      logEvent(MSG_FILE, "RLY", l.c_str());
      return;
    }
  }
  Serial.println("relay queue full - dropped");
}

void processRelays() {
  for (int i = 0; i < 4; i++) {
    if (relayQ[i].used && millis() >= relayQ[i].due) {
      if (radio.send(relayQ[i].buf, relayQ[i].n)) stats.relayed++;
      relayQ[i].used = false;
    }
  }
}

// ---------- receiving ----------
void deliver(const Header& h, const char* text, NodeInfo* nd) {
  if (h.type == T_MSG) {
    Serial.printf("RX msg from N%u (%u hop): %s\n", h.src, h.hop + 1, text);
    String to = (h.dst == BROADCAST) ? String("all") : String("me");
    String l = String("N") + String(h.src) + ">" + to + " h" + String(h.hop + 1) + ": " + text;
    logEvent(MSG_FILE, "RX", l.c_str());
    beep(750, 150);
  } else if (h.type == T_GPS) {
    applyPosition(nd, text);
    Serial.printf("RX beacon from N%u: %s\n", h.src, text);
  } else if (h.type == T_SOS) {
    applyPosition(nd, text);
    Serial.printf("RX SOS from N%u!\n", h.src);
    bool already = (alertActive && sosFrom == h.src);   // SOS is sent 3x; only alert once
    sosFrom = h.src;
    alertActive = true;
    screen = SOS;
    if (!already) {
      lastAlarm = 0;
      beep(2000, 400);
      String l = String("N") + String(h.src) + ">all: SOS";
      logEvent(MSG_FILE, "RX", l.c_str());
      logEvent(LOG_FILE, "SOS", l.c_str());
    }
    draw();
  }
}

void handleRadioReceive() {
  uint8_t rx[255];
  int n = radio.receive(rx, sizeof rx);
  if (n <= 0) return;

  Header h;
  uint8_t out[256];
  int m = openPacket(rx, n, h, out);
  if (m < 0) {
    stats.bad++;
    Serial.println("RX auth FAILED - packet rejected");
    logEvent(MSG_FILE, "BAD", "auth failed");
    return;
  }
  // only authenticated packets reach the dedupe cache, so forged IDs cannot poison it
  if (h.src == MY_ID || seenBefore(h.src, h.id)) {
    stats.dupes++;
    Serial.printf("RX duplicate (N%u id=%u) dropped\n", h.src, h.id);
    return;
  }
  markSeen(h.src, h.id);
  stats.rx++;

  NodeInfo* nd = nodeFor(h.src);
  if (nd) { nd->seen = millis(); nd->hops = h.hop + 1; }

  bool forMe = (h.dst == MY_ID || h.dst == BROADCAST);
  if (forMe) deliver(h, (const char*)out, nd);

  if (h.dst != MY_ID) {
    if (h.ttl > 0) scheduleRelay(rx, n, h);
    else Serial.println("ttl exhausted - not relaying");
  }
}

// ---------- test tools: fake neighbours over serial ----------
void handleInject(const char* cmd) {
  char t[8];
  int src, dst, ttl, off = 0;
  int got = sscanf(cmd, "!inject %7s %d %d %d %n", t, &src, &dst, &ttl, &off);
  if (got < 4) {
    Serial.println("usage: !inject <msg|gps|sos> <src> <dst> <ttl> <text>   (dst 255 = everyone)");
    return;
  }
  const char* payload = cmd + off;
  if (!*payload) payload = (!strcmp(t, "msg")) ? "test" : "-23.50000,-51.80000,80";
  uint8_t type = 0;
  if (!strcmp(t, "msg")) type = T_MSG;
  else if (!strcmp(t, "gps")) type = T_GPS;
  else if (!strcmp(t, "sos")) type = T_SOS;
  else { Serial.println("type must be msg, gps or sos"); return; }

  uint8_t pkt[255];
  size_t n = buildPacket(type, src, dst, injId++, ttl, 0, (const uint8_t*)payload, strlen(payload), pkt);
  memcpy(lastInj, pkt, n);
  lastInjN = n;
  if (tamperNext) { pkt[HDR + 12] ^= 0x01; tamperNext = false; Serial.println("(corrupted in transit)"); }
  radio.inject(pkt, n, 800);
  Serial.printf("injected: N%d -> %d, ttl %d, \"%s\" (arrives in 0.8 s)\n", src, dst, ttl, payload);
}

void printStatus() {
  Serial.printf("node %d | radio %s %s | bat %d%% | gps %s | tx %d rx %d rly %d dup %d bad %d\n",
                MY_ID, radio.name(), radio.online() ? "online" : "OFFLINE", battPct,
                gps.location.isValid() ? "fix" : "no-fix",
                stats.tx, stats.rx, stats.relayed, stats.dupes, stats.bad);
}

void handleSerialInput() {
  if (!Serial.available()) return;
  String s = Serial.readStringUntil('\n');
  s.trim();
  if (!s.length()) return;

  if (s == "!status") {
    printStatus();
  } else if (s == "!sos") {
    triggerSos();
    draw();
  } else if (s == "!clear") {
    clearAlert();
    if (screen == SOS) screen = MENU;
    draw();
    Serial.println("alert cleared");
  } else if (s == "!tamper") {
    tamperNext = true;
    Serial.println("next injected packet will be corrupted");
  } else if (s == "!dup") {
    if (lastInjN) { radio.inject(lastInj, lastInjN, 800); Serial.println("re-injected the last packet (same id)"); }
    else Serial.println("nothing to repeat yet");
  } else if (s.startsWith("!inject")) {
    handleInject(s.c_str());
  } else if (s.startsWith("!")) {
    Serial.println("commands: !status !sos !clear !inject !dup !tamper. Anything else is sent as a message (@3 text = to node 3).");
  } else {
    sendChat(s);
  }
}

// ---------- indicators ----------
void updateLeds() {
  static unsigned long t = 0;
  static bool blinkState = false;
  if (radio.online()) {
    digitalWrite(LED_GREEN, HIGH);
  } else if (millis() - t > 500) {      // slow blink while the radio is offline
    t = millis();
    blinkState = !blinkState;
    digitalWrite(LED_GREEN, blinkState);
  }
  digitalWrite(LED_RED, alertActive ? HIGH : LOW);
}

void updateAlarm() {
  // an alert received from another node keeps beeping until you cancel it
  if (alertActive && sosFrom != 0 && millis() - lastAlarm > 1200) {
    lastAlarm = millis();
    beep(2000, 400);
  }
}

// ---------- setup / loop ----------
void setup() {
  Serial.begin(115200);
  Serial.setTimeout(20);
  Serial1.begin(9600, SERIAL_8N1, GPS_RX, GPS_TX);

  pinMode(BTN_UP, INPUT_PULLUP);
  pinMode(BTN_DOWN, INPUT_PULLUP);
  pinMode(BTN_SEL, INPUT_PULLUP);
  pinMode(BTN_SOS, INPUT_PULLUP);
  pinMode(LED_GREEN, OUTPUT);
  pinMode(LED_RED, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);

  mbedtls_gcm_init(&gcm);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, AES_KEY, 128);
  esp_fill_random(noncePrefix, sizeof noncePrefix);
  nextId = esp_random() & 0xFFFF;
  radio.begin(MY_ID);

  tft.begin();
  tft.setRotation(1);

  // boot splash
  tft.fillScreen(ILI9341_BLACK);
  tft.setTextColor(ILI9341_YELLOW);
  tft.setTextSize(3);
  tft.setCursor(10, 20);
  tft.println("AtlasRF");
  tft.setTextSize(2);
  tft.setTextColor(ILI9341_LIGHTGREY);
  tft.setCursor(10, 60);
  tft.println("Secure off-grid mesh");
  tft.setCursor(10, 85);
  tft.print("Node "); tft.print(MY_ID); tft.println("  v1.0");

  sdOk = SD.begin(SD_CS);
  tft.setCursor(10, 130);
  tft.setTextColor(sdOk ? ILI9341_GREEN : ILI9341_ORANGE);
  tft.println(sdOk ? "SD: OK" : "SD: FAIL");
  tft.setCursor(10, 155);
  tft.setTextColor(ILI9341_WHITE);
  tft.print("Radio: "); tft.println(radio.name());
  Serial.println(sdOk ? "SD ready" : "SD init FAILED");
  logEvent(LOG_FILE, "BOOT", "node up");

  battPct = readBattery();
  lastBeacon = millis() - (BEACON_MS - 5000);   // first beacon ~5 s after boot
  delay(1500);

  draw();
  Serial.println("Type a message, or !help for commands.");
}

void loop() {
  radio.poll();
  while (Serial1.available()) gps.encode(Serial1.read());

  handleSerialInput();
  processRelays();
  handleRadioReceive();
  processSosRepeats();
  updateAlarm();
  updateLeds();

  if (millis() - lastBatt > 1000) {
    lastBatt = millis();
    battPct = readBattery();
  }

  bool up = pressed(bUp);
  bool dn = pressed(bDn);
  bool sel = pressed(bSel);
  bool sos = pressed(bSos);
  bool redraw = false;

  if (sos) {
    triggerSos();
    redraw = true;
  } else if (screen == MENU) {
    if (up)  { selected = (selected + NUM_ITEMS - 1) % NUM_ITEMS; redraw = true; }
    if (dn)  { selected = (selected + 1) % NUM_ITEMS; redraw = true; }
    if (sel) { screen = DETAIL; redraw = true; }
  } else if (sel) {
    if (screen == SOS) clearAlert();
    screen = MENU;
    redraw = true;
  }

  if (logDirty) {
    logDirty = false;
    if (screen == DETAIL && selected == MSG_ITEM) redraw = true;
  }

  if (redraw) {
    draw();
    lastGpsDraw = 0;
    lastRefresh = 0;
    lastHdr = millis();
  }

  if (screen == DETAIL && selected == GPS_ITEM && millis() - lastGpsDraw > 500) {
    lastGpsDraw = millis();
    updateGps();
  }

  if (screen == DETAIL && millis() - lastRefresh > 1000) {
    lastRefresh = millis();
    if (selected == NODE_ITEM) updateNodes();
    else if (selected == SET_ITEM) drawSettings();
  }

  if (screen == MENU && millis() - lastHdr > 2000) {
    lastHdr = millis();
    drawHeaderStatus();
  }

  // beacon every 15 s: position (or "-" without a fix) plus battery level
  if (radio.online() && millis() - lastBeacon > BEACON_MS) {
    lastBeacon = millis();
    char b[40];
    makePosPayload(b, sizeof b);
    transmit(T_GPS, BROADCAST, b, false);
  }

  // log own position to the SD every 5 s while there is a fix
  if (gps.location.isValid() && millis() - lastGpsLog > 5000) {
    lastGpsLog = millis();
    char buf[40];
    snprintf(buf, sizeof buf, "%.6f,%.6f,%d", gps.location.lat(), gps.location.lng(), (int)gps.satellites.value());
    logEvent(LOG_FILE, "GPS", buf);
  }
}