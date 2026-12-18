// SPDX-License-Identifier: MIT
//
// 周りのWi-Fiを調べる、シリアル操作の小さな監査ツール(修正版)。
// STEP 4 の解答例: wifi_scanner_vulnerable.ino の問題A〜Cを直したもの。
// 機能は脆弱版と同じで、違うのは問題A〜Cの部分だけ。直し方は一例。
//
//   問題A  SSID の配列を 32文字+終端 の大きさにし、大きさを超えずにコピーする (CERT STR31-C)
//   問題B  SSID の制御文字を「.」に置き換えてから出力する                    (CERT STR02-C)
//   問題C  コマンドの番号は、数字だけか・範囲内かを確かめてから使う          (CERT ARR30-C)
//
// 使い方:
//   1. Arduino IDE の「ファイル → 開く」でこのファイルを開き、→(書き込み)を押す。
//   2. シリアルモニタを開き、115200 baud、改行を「LFのみ」にする。
//   3. help と入力して Enter。scan で周りのAPを調べ、audit で危ない設定を探す。
//
// scan active 以外のコマンドは受信だけ(パッシブスキャン)で動き、電波を送らない。
// scan active は、スマートフォンなどがWi-Fiを探すときと同じ Probe Request を送る。
// 調べてよいのは自分の環境だけ。他人のネットワークに接続を試したりしない。

#include <WiFi.h>
#include <stdio.h>

const size_t MAX_LINE = 48;  // 1行の最大の長さ
const int MAX_APS = 30;      // 覚えておくAPの数

struct Ap {
  char ssid[33];  // SSID は最大32バイト。終端の '\0' の分も取る      (問題A)
  int32_t rssi;
  int32_t channel;
  wifi_auth_mode_t auth;
  char bssid[18];
  uint8_t mac[6];
};
Ap aps[MAX_APS];
int apCount = 0;
unsigned long lastScanMs = 0;

// ---- 問題の部分(脆弱版と修正版で違う) ------------------------------------

// 配列の大きさを超えずにコピーする。長すぎる分は切り捨てる(問題A)
void storeSsid(Ap& a, const char* ssid) {
  snprintf(a.ssid, sizeof(a.ssid), "%s", ssid);
}

// 表示できない文字(制御文字)を「.」に置き換える(問題B)
String safeText(const char* s) {
  String out;
  for (size_t i = 0; s[i] != '\0'; i++) {
    unsigned char c = (unsigned char)s[i];  // 日本語(UTF-8)のバイトはそのまま残す
    out += (c < 0x20 || c == 0x7F) ? '.' : (char)c;
  }
  return out;
}

// コマンドの引数を番号にする。1〜2桁の数字でなければ -1(問題C)
long argNumber(const String& s) {
  if (s.length() == 0 || s.length() > 2) return -1;
  for (size_t i = 0; i < s.length(); i++) {
    if (s[i] < '0' || s[i] > '9') return -1;
  }
  return s.toInt();
}

// 番号のAPを返す。範囲外なら nullptr(問題C)
Ap* apAt(long no) {
  if (no < 0 || no >= apCount) return nullptr;
  return &aps[no];
}

// ---- 共通の部品(脆弱版と修正版で同じ) -----------------------------------

const char* authName(wifi_auth_mode_t a) {
  switch (a) {
    case WIFI_AUTH_OPEN:            return "OPEN";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/WPA3";
    default:                        return "OTHER";
  }
}

// シリアルから1行読む。長すぎる行は丸ごと捨てる
bool readLine(String& line) {
  static String buf;
  static bool tooLong = false;
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      bool ok = !tooLong;
      line = buf;
      buf = "";
      tooLong = false;
      if (!ok) Serial.println("line too long; ignored.");
      return ok;
    }
    if (buf.length() >= MAX_LINE) {
      tooLong = true;
    } else {
      buf += c;
    }
  }
  return false;
}

// 小さい正の数を読む。数字以外や範囲外なら既定値を返す
long countArg(const String& s, long def, long lo, long hi) {
  if (s.length() == 0 || s.length() > 3) return def;
  for (size_t i = 0; i < s.length(); i++) {
    if (s[i] < '0' || s[i] > '9') return def;
  }
  long v = s.toInt();
  return (v < lo || v > hi) ? def : v;
}

// 何か入力されたら true(長い処理を途中で止めるため)
bool keyPressed() {
  if (Serial.available() == 0) return false;
  while (Serial.available() > 0) Serial.read();
  return true;
}

// ---- スキャン ----------------------------------------------------------------

// 周りのAPを探し、強い順に並べる。
// パッシブスキャンは受信だけ。アクティブスキャンは各チャネルで Probe Request を送り、
// APの応答(Probe Response)を待つので速いが、自分の存在を周りに知らせることになる
void scanAps(bool active) {
  Serial.println(active ? "scanning (active: sends Probe Requests)..."
                        : "scanning (passive: listen only, about 5 s)...");
  // async, hidden, passive, ms/ch
  int n = WiFi.scanNetworks(false, true, !active, active ? 120 : 400);
  apCount = 0;
  for (int i = 0; i < n && apCount < MAX_APS; i++) {
    Ap& a = aps[apCount];
    snprintf(a.bssid, sizeof(a.bssid), "%s", WiFi.BSSIDstr(i).c_str());
    memcpy(a.mac, WiFi.BSSID(i), sizeof(a.mac));
    a.rssi = WiFi.RSSI(i);
    a.channel = WiFi.channel(i);
    a.auth = WiFi.encryptionType(i);
    storeSsid(a, WiFi.SSID(i).c_str());
    apCount++;
  }
  WiFi.scanDelete();
  // 電波の強い順に並べ替える(件数が少ないので単純な挿入ソート)
  for (int i = 1; i < apCount; i++) {
    Ap t = aps[i];
    int j = i - 1;
    while (j >= 0 && aps[j].rssi < t.rssi) {
      aps[j + 1] = aps[j];
      j--;
    }
    aps[j + 1] = t;
  }
  lastScanMs = millis();
}

bool needScan() {
  if (apCount > 0) return false;
  Serial.println("no scan result. run scan first.");
  return true;
}

// ---- 表示 ----------------------------------------------------------------

void printHeader() {
  Serial.println("NO  BSSID              CH  RSSI  SECURITY   SSID");
}

void printRow(int no, const Ap& a) {
  Serial.printf("%2d  %-17s  %2ld  %4ld  %-9s  ", no, a.bssid, (long)a.channel,
                (long)a.rssi, authName(a.auth));
  Serial.println(a.ssid[0] == '\0' ? "<hidden>" : safeText(a.ssid));
}

// 1台のAPについて、設定の弱点を調べる。見つけた数を返す
int checkAp(int no, const Ap& a, bool verbose) {
  int found = 0;
  const char* level = nullptr;
  const char* msg = nullptr;
  switch (a.auth) {
    case WIFI_AUTH_OPEN:
      level = "HIGH"; msg = "no encryption: anyone nearby can read the traffic"; break;
    case WIFI_AUTH_WEP:
      level = "HIGH"; msg = "WEP is broken: use WPA2 or WPA3"; break;
    case WIFI_AUTH_WPA_PSK:
      level = "HIGH"; msg = "WPA (TKIP) is outdated: use WPA2 or WPA3"; break;
    case WIFI_AUTH_WPA_WPA2_PSK:
      level = "MED"; msg = "old WPA is still allowed: use WPA2 only"; break;
    case WIFI_AUTH_WPA2_WPA3_PSK:
      level = "LOW"; msg = "WPA2/WPA3 transition mode: clients can be downgraded to WPA2"; break;
    default:
      break;
  }
  if (msg != nullptr) {
    Serial.printf("[%s] #%d %s: %s\n", level, no, a.bssid, msg);
    found++;
  }
  if (a.ssid[0] == '\0') {
    Serial.printf("[INFO] #%d %s: hidden SSID: hiding the name does not protect the network\n",
                  no, a.bssid);
    found++;
  }
  // 同じ名前なのに暗号化方式が違うAP(なりすましAPか、設定の不一致)
  for (int i = 0; i < apCount; i++) {
    if (i == no || a.ssid[0] == '\0') continue;
    if (strcmp(aps[i].ssid, a.ssid) == 0 && aps[i].auth != a.auth) {
      Serial.printf("[MED] #%d %s: same SSID as #%d but %s vs %s: possible fake AP\n", no,
                    a.bssid, i, authName(a.auth), authName(aps[i].auth));
      found++;
      break;
    }
  }
  if (verbose && found == 0) Serial.println("no weak settings found.");
  return found;
}

// ---- コマンド ---------------------------------------------------------------

void cmdHelp(const String& arg);

void cmdScan(const String& arg) {
  // scan [active] [n]
  String rest = arg;
  bool active = false;
  if (rest.startsWith("active")) {
    active = true;
    rest = rest.substring(6);
    rest.trim();
  }
  long n = countArg(rest, 20, 1, MAX_APS);
  scanAps(active);
  Serial.printf("%d access points found (strongest first).\n", apCount);
  printHeader();
  for (int i = 0; i < apCount && i < n; i++) printRow(i, aps[i]);
}

void cmdAp(const String& arg) {
  if (needScan()) return;
  long no = argNumber(arg);
  Ap* a = apAt(no);
  if (a == nullptr) {
    Serial.println("usage: ap <no>   (no = NO column of scan)");
    return;
  }
  Serial.printf("bssid    %s\nchannel  %ld\nrssi     %ld dBm\nsecurity %s\nssid     ", a->bssid,
                (long)a->channel, (long)a->rssi, authName(a->auth));
  Serial.println(a->ssid[0] == '\0' ? "<hidden>" : safeText(a->ssid));
  checkAp((int)no, *a, true);
}

void cmdAudit(const String&) {
  if (needScan()) return;
  int total = 0;
  for (int i = 0; i < apCount; i++) total += checkAp(i, aps[i], false);
  Serial.printf("%d finding(s) in %d access points.\n", total, apCount);
}

void cmdChannels(const String&) {
  if (needScan()) return;
  int count[15] = {0};
  for (int i = 0; i < apCount; i++) {
    if (aps[i].channel >= 1 && aps[i].channel <= 14) count[aps[i].channel]++;
  }
  Serial.println("CH  APs");
  for (int ch = 1; ch <= 13; ch++) {
    Serial.printf("%2d  %3d  ", ch, count[ch]);
    for (int k = 0; k < count[ch]; k++) Serial.print('#');
    Serial.println();
  }
  // 重ならない 1 / 6 / 11 のうち、いちばん空いているチャネル
  int best = 1;
  for (int ch : {6, 11}) {
    if (count[ch] < count[best]) best = ch;
  }
  Serial.printf("least crowded of 1/6/11: channel %d\n", best);
}

void cmdFind(const String& arg) {
  if (needScan()) return;
  if (arg.length() == 0) {
    Serial.println("usage: find <text>");
    return;
  }
  String key = arg;
  key.toLowerCase();
  int hits = 0;
  printHeader();
  for (int i = 0; i < apCount; i++) {
    String name = String(aps[i].ssid);
    name.toLowerCase();
    if (name.indexOf(key) >= 0) {
      printRow(i, aps[i]);
      hits++;
    }
  }
  Serial.printf("%d match(es).\n", hits);
}

// 1台のAPの電波の強さを繰り返し測る。強くなる方へ動けば、置き場所を探せる
void cmdTrack(const String& arg) {
  if (needScan()) return;
  int sp = arg.indexOf(' ');
  String first = sp < 0 ? arg : arg.substring(0, sp);
  long times = countArg(sp < 0 ? "" : arg.substring(sp + 1), 10, 1, 60);
  long no = argNumber(first);
  Ap* a = apAt(no);
  if (a == nullptr) {
    Serial.println("usage: track <no> [times 1-60]");
    return;
  }
  Ap target = *a;
  Serial.printf("tracking %s on channel %ld. press Enter to stop.\n", target.bssid,
                (long)target.channel);
  for (long t = 0; t < times; t++) {
    int n = WiFi.scanNetworks(false, true, true, 300, (uint8_t)target.channel, nullptr,
                              target.mac);
    if (n > 0) {
      long rssi = WiFi.RSSI(0);
      Serial.printf("%2ld  %4ld dBm  ", t + 1, rssi);
      for (long k = 0; k < (rssi + 100) / 3 && k < 30; k++) Serial.print('#');
      Serial.println();
    } else {
      Serial.printf("%2ld  not heard\n", t + 1);
    }
    WiFi.scanDelete();
    if (keyPressed()) break;
  }
}

// 記録用に CSV で出す。シリアルモニタの表示をコピーして保存する
void cmdExport(const String&) {
  if (needScan()) return;
  Serial.println("no,bssid,channel,rssi,security,ssid");
  for (int i = 0; i < apCount; i++) {
    String name = safeText(aps[i].ssid);
    name.replace("\"", "\"\"");  // CSV: 引用符は2つ重ねる
    Serial.printf("%d,%s,%ld,%ld,%s,\"", i, aps[i].bssid, (long)aps[i].channel,
                  (long)aps[i].rssi, authName(aps[i].auth));
    Serial.print(name);
    Serial.println("\"");
  }
}

void cmdStatus(const String&) {
  Serial.printf("aps=%d", apCount);
  if (apCount > 0) Serial.printf(" last_scan=%lus ago", (millis() - lastScanMs) / 1000);
  Serial.println();
}

void cmdClear(const String&) {
  apCount = 0;
  Serial.println("cleared.");
}

// コマンドの表。help はこの表から作るので、追加したコマンドは必ず help に出る
struct Command {
  const char* name;
  const char* args;
  const char* help;
  void (*run)(const String& arg);
};
const Command COMMANDS[] = {
  {"help",     "",              "this list", cmdHelp},
  {"scan",     "[active] [n]",  "find access points, list the n strongest (default 20). active sends Probe Requests", cmdScan},
  {"ap",       "<no>",          "details and weak settings of one access point", cmdAp},
  {"audit",    "",              "check all access points for weak settings", cmdAudit},
  {"channels", "",              "access points per channel, least crowded of 1/6/11", cmdChannels},
  {"find",     "<text>",        "access points whose SSID contains text", cmdFind},
  {"track",    "<no> [times]",  "measure the signal of one access point repeatedly", cmdTrack},
  {"export",   "",              "print the scan result as CSV", cmdExport},
  {"status",   "",              "number of access points and age of the scan", cmdStatus},
  {"clear",    "",              "forget the scan result", cmdClear},
};
const int COMMAND_COUNT = sizeof(COMMANDS) / sizeof(COMMANDS[0]);

void cmdHelp(const String&) {
  Serial.println("Commands:");
  for (int i = 0; i < COMMAND_COUNT; i++) {
    String usage = String(COMMANDS[i].name) + " " + COMMANDS[i].args;
    Serial.printf("  %-22s %s\n", usage.c_str(), COMMANDS[i].help);
  }
}

void runCommand(const String& line) {
  int sp = line.indexOf(' ');
  String cmd = sp < 0 ? line : line.substring(0, sp);
  String arg = sp < 0 ? "" : line.substring(sp + 1);
  cmd.toLowerCase();
  arg.trim();

  if (cmd.length() == 0) return;
  Serial.print("> ");
  Serial.println(line);
  for (int i = 0; i < COMMAND_COUNT; i++) {
    if (cmd == COMMANDS[i].name) {
      COMMANDS[i].run(arg);
      return;
    }
  }
  Serial.println("unknown command. type help.");
}

// ---- 起動画面 ---------------------------------------------------------------

unsigned bootOk = 0;
unsigned bootTotal = 0;

// Linux の起動画面のように、起動の各段階を1行ずつ表示する
void bootLine(const char* tag, const String& what) {
  unsigned long ms = millis();
  Serial.printf("[%5lu.%03lu] %s ", ms / 1000, ms % 1000, tag);
  Serial.println(what);
}

void bootStep(bool ok, const String& what) {
  bootTotal++;
  if (ok) bootOk++;
  bootLine(ok ? "[  OK  ]" : "[FAILED]", what);
}

void printBanner() {
  Serial.println();
  Serial.println(F(" _       ___ _______    _____"));
  Serial.println(F("| |     / (_) ____(_)  / ___/_________ _____  ____  ___  _____"));
  Serial.println(F("| | /| / / / /_  / /   \\__ \\/ ___/ __ `/ __ \\/ __ \\/ _ \\/ ___/"));
  Serial.println(F("| |/ |/ / / __/ / /   ___/ / /__/ /_/ / / / / / / /  __/ /"));
  Serial.println(F("|__/|__/_/_/   /_/   /____/\\___/\\__,_/_/ /_/_/ /_/\\___/_/"));
  Serial.println();
  Serial.println(F("   ~~ ((( o ))) ~~   Wi-Fi audit tool (wifi_scanner_fixed)"));
  Serial.println(F("================================================================="));
}

void setup() {
  Serial.begin(115200);
  delay(500);
  printBanner();
  bootStep(true, "Started serial port (115200 baud)");
  bootLine("[ INFO ]", String("CPU: ") + ESP.getChipModel() + " rev " + ESP.getChipRevision() +
                           ", " + ESP.getCpuFreqMHz() + " MHz, " + (ESP.getFreeHeap() / 1024) +
                           " KB free heap");
  bool radio = WiFi.mode(WIFI_STA);  // 無線を使える状態にする。どこにも接続しない
  bootStep(radio, "Initialized Wi-Fi radio (not connected to any network)");
  bootLine("[ INFO ]", String("Wi-Fi MAC ") + WiFi.macAddress());
  bootStep(COMMAND_COUNT > 0, String("Registered ") + COMMAND_COUNT + " commands");
  Serial.println();
  if (bootOk == bootTotal) {
    Serial.printf("Boot finished: %u/%u OK\n", bootOk, bootTotal);
  } else {
    Serial.printf("Boot finished with %u failure(s): %u/%u OK\n", bootTotal - bootOk, bootOk,
                  bootTotal);
  }
  Serial.println("Type help.");
}

void loop() {
  String line;
  if (readLine(line)) {
    line.trim();
    runCommand(line);
  }
}
