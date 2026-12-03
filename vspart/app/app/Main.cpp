#include <windows.h>
#include <winevt.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#pragma comment(lib, "wevtapi.lib")

using namespace std;

typedef vector<pair<string, long long>> Rows;

int g_hours = 24;
int g_runs = 1;
int g_verbose = 1;
string g_out;

long long g_total = 0;
int g_channelsOk = 0, g_channelsSkipped = 0;
map<int, long long> g_levels;
map<string, long long> g_providers;
map<string, long long> g_buckets;
map<string, long long> g_ids;

void ResetStats() {
    g_total = 0;
    g_channelsOk = 0;
    g_channelsSkipped = 0;
    g_levels.clear();
    g_providers.clear();
    g_buckets.clear();
    g_ids.clear();
}

string ToUtf8(const wchar_t* w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return "";
    string s(n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, NULL, NULL);
    return s;
}

void PrintError(const char* func, DWORD code, const char* operation) {
    char msg[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), msg, sizeof(msg), NULL);
    for (int i = (int)strlen(msg) - 1; i >= 0 && (msg[i] == '\r' || msg[i] == '\n' || msg[i] == ' '); i--)
        msg[i] = '\0';
    fprintf(stderr, "ERROR func=%s code=%lu msg=\"%s\" operation=\"%s\"\n", func, code, msg, operation);
}

void LogTime(const char* text) {
    if (!g_verbose) return;
    SYSTEMTIME t;
    GetLocalTime(&t);
    printf("[%02d:%02d:%02d.%03d] %s\n", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, text);
}

SYSTEMTIME ToLocal(ULONGLONG ft64) {
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(ft64 & 0xFFFFFFFF);
    ft.dwHighDateTime = (DWORD)(ft64 >> 32);
    SYSTEMTIME utc, local;
    FileTimeToSystemTime(&ft, &utc);
    SystemTimeToTzSpecificLocalTime(NULL, &utc, &local);
    return local;
}

const char* LevelName(int level) {
    switch (level) {
    case 1: return "Critical";
    case 2: return "Error";
    case 3: return "Warning";
    case 4: return "Information";
    case 5: return "Verbose";
    }
    return "LogAlways";
}

void ProcessEvent(EVT_HANDLE ctx, EVT_HANDLE ev, vector<BYTE>& buf) {
    DWORD used = 0, count = 0;
    BOOL ok = EvtRender(ctx, ev, EvtRenderEventValues, (DWORD)buf.size(), buf.data(), &used, &count);
    if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        buf.resize(used);
        ok = EvtRender(ctx, ev, EvtRenderEventValues, (DWORD)buf.size(), buf.data(), &used, &count);
    }
    if (!ok) {
        PrintError("EvtRender", GetLastError(), "reading event fields");
        return;
    }

    EVT_VARIANT* v = (EVT_VARIANT*)buf.data();
    if (v[EvtSystemEventID].Type != EvtVarTypeUInt16 || v[EvtSystemTimeCreated].Type != EvtVarTypeFileTime)
        return;

    int id = v[EvtSystemEventID].UInt16Val;
    int level = (v[EvtSystemLevel].Type == EvtVarTypeByte) ? v[EvtSystemLevel].ByteVal : 0;
    string provider = (v[EvtSystemProviderName].Type == EvtVarTypeString)
        ? ToUtf8(v[EvtSystemProviderName].StringVal) : "(unknown)";

    SYSTEMTIME t = ToLocal(v[EvtSystemTimeCreated].FileTimeVal);
    char bucket[32];
    if (g_hours > 48) sprintf_s(bucket, "%04d-%02d-%02d", t.wYear, t.wMonth, t.wDay);
    else              sprintf_s(bucket, "%04d-%02d-%02d %02d:00", t.wYear, t.wMonth, t.wDay, t.wHour);

    g_total++;
    g_levels[level]++;
    g_providers[provider]++;
    g_buckets[bucket]++;
    g_ids[provider + " ID=" + to_string(id)]++;
}

bool ReadChannel(const wchar_t* channel, EVT_HANDLE ctx, vector<BYTE>& buf) {
    wstring query = L"*[System[TimeCreated[timediff(@SystemTime) <= "
        + to_wstring((long long)g_hours * 3600000LL) + L"]]]";

    EVT_HANDLE hQuery = EvtQuery(NULL, channel, query.c_str(), EvtQueryChannelPath | EvtQueryForwardDirection);
    if (!hQuery) return false;

    EVT_HANDLE events[64];
    DWORD got = 0;
    while (EvtNext(hQuery, 64, events, INFINITE, 0, &got)) {
        for (DWORD i = 0; i < got; i++) {
            ProcessEvent(ctx, events[i], buf);
            EvtClose(events[i]);
        }
    }
    DWORD err = GetLastError();
    if (err != ERROR_NO_MORE_ITEMS)
        PrintError("EvtNext", err, "reading channel");

    EvtClose(hQuery);
    return true;
}

bool CollectAll() {
    EVT_HANDLE ctx = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    if (!ctx) {
        PrintError("EvtCreateRenderContext", GetLastError(), "creating render context");
        return false;
    }
    EVT_HANDLE hEnum = EvtOpenChannelEnum(NULL, 0);
    if (!hEnum) {
        PrintError("EvtOpenChannelEnum", GetLastError(), "listing channels");
        EvtClose(ctx);
        return false;
    }

    vector<BYTE> buf(4096);
    wchar_t name[512];
    DWORD used = 0;
    while (EvtNextChannelPath(hEnum, 512, name, &used)) {
        if (ReadChannel(name, ctx, buf)) g_channelsOk++;
        else g_channelsSkipped++;
    }
    DWORD err = GetLastError();
    if (err != ERROR_NO_MORE_ITEMS)
        PrintError("EvtNextChannelPath", err, "listing channels");

    EvtClose(hEnum);
    EvtClose(ctx);
    return true;
}

long long Sum(const map<string, long long>& m) {
    long long s = 0;
    for (auto& p : m) s += p.second;
    return s;
}

bool CheckSums() {
    long long byLevel = 0;
    for (auto& p : g_levels) byLevel += p.second;
    return byLevel == g_total && Sum(g_providers) == g_total
        && Sum(g_buckets) == g_total && Sum(g_ids) == g_total;
}

Rows LevelRows() {
    Rows r;
    for (auto& p : g_levels) r.push_back(make_pair(string(LevelName(p.first)), p.second));
    return r;
}

Rows Top(const map<string, long long>& m, size_t n) {
    Rows r(m.begin(), m.end());
    sort(r.begin(), r.end(), [](const pair<string, long long>& a, const pair<string, long long>& b) {
        return a.second != b.second ? a.second > b.second : a.first < b.first;
        });
    if (r.size() > n) r.resize(n);
    return r;
}

void PrintRows(const char* title, const Rows& rows) {
    printf("\n--- %s ---\n", title);
    for (auto& r : rows) printf("  %-60s %lld\n", r.first.c_str(), r.second);
}

void SaveCsv(const string& file, const char* header, const Rows& rows) {
    FILE* f = NULL;
    if (fopen_s(&f, (g_out + "\\" + file).c_str(), "w") != 0 || !f) {
        fprintf(stderr, "ERROR: cannot open %s\n", file.c_str());
        return;
    }
    fprintf(f, "%s\n", header);
    for (auto& r : rows) {
        string name = "\"";
        for (char c : r.first) { if (c == '"') name += '"'; name += c; }
        fprintf(f, "%s\",%lld\n", name.c_str(), r.second);
    }
    fclose(f);
}

int NextRunNumber() {
    if (g_out.empty()) return 1;
    FILE* f = NULL;
    if (fopen_s(&f, (g_out + "\\runs.csv").c_str(), "r") != 0 || !f) return 1;
    int lines = 0, ch;
    while ((ch = fgetc(f)) != EOF) if (ch == '\n') lines++;
    fclose(f);
    return lines > 0 ? lines : 1;
}

void SaveAll(int run, double ms, bool checkOk) {
    string runsPath = g_out + "\\runs.csv";
    FILE* f = NULL;
    bool isNew = (fopen_s(&f, runsPath.c_str(), "r") != 0 || !f);
    if (f) fclose(f);
    if (fopen_s(&f, runsPath.c_str(), "a") == 0 && f) {
        if (isNew) fprintf(f, "run,hours,events,elapsed_ms,check\n");
        fprintf(f, "%d,%d,%lld,%.3f,%s\n", run, g_hours, g_total, ms, checkOk ? "OK" : "FAIL");
        fclose(f);
    }

    string tail = "_" + to_string(g_hours) + "h.csv";
    SaveCsv("levels" + tail, "level,count", LevelRows());
    SaveCsv("providers" + tail, "provider,count", Top(g_providers, g_providers.size()));
    SaveCsv("buckets" + tail, "bucket,count", Rows(g_buckets.begin(), g_buckets.end()));
    SaveCsv("top_ids" + tail, "id,count", Top(g_ids, 10));
}

int DoRun(int index) {
    ResetStats();

    int run = g_out.empty() ? index : NextRunNumber();
    printf("Run %d\n", run);
    LogTime("START");

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    bool ok = CollectAll();
    QueryPerformanceCounter(&t1);
    if (!ok) return 1;
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    bool checkOk = CheckSums();

    if (g_verbose) {
        printf("\n=== All channels, interval %d h ===\n", g_hours);
        printf("Channels read: %d, skipped: %d\n", g_channelsOk, g_channelsSkipped);
        printf("Events processed: %lld\n", g_total);
        printf("Sum check: %s\n", checkOk ? "OK" : "FAIL");
        printf("Elapsed time: %.3f ms\n", ms);

        PrintRows("Events by level", LevelRows());
        PrintRows("Events by provider (top 10)", Top(g_providers, 10));
        PrintRows(g_hours > 48 ? "Events by day" : "Events by hour",
            Rows(g_buckets.begin(), g_buckets.end()));
        PrintRows("Most frequent event IDs (top 10)", Top(g_ids, 10));
    }

    if (!g_out.empty()) SaveAll(run, ms, checkOk);

    LogTime("END");
    return checkOk ? 0 : 2;
}

void Usage() {
    fprintf(stderr,
        "Usage: EventStats.exe [--hours N] [--runs N] [--verbose 0|1] [--out folder]\n"
        "  --hours N      analysis interval in hours (default 24)\n"
        "  --runs N       repeat the collection N times in a row (default 1)\n"
        "  --verbose 0|1  1 = full output, 0 = only the run number (default 1)\n"
        "  --out folder   folder for CSV files (default: no CSV)\n");
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);

    for (int i = 1; i < argc; i += 2) {
        string key = argv[i];
        if (i + 1 >= argc) { Usage(); return 1; }
        int value = atoi(argv[i + 1]);
        if (key == "--hours" && value > 0) g_hours = value;
        else if (key == "--runs" && value > 0) g_runs = value;
        else if (key == "--verbose" && (value == 0 || value == 1)) g_verbose = value;
        else if (key == "--out") g_out = argv[i + 1];
        else { Usage(); return 1; }
    }

    if (!g_out.empty() && !CreateDirectoryA(g_out.c_str(), NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        PrintError("CreateDirectoryA", GetLastError(), "creating output folder");
        return 1;
    }   

    int result = 0;
    for (int i = 1; i <= g_runs; i++) {
        int code = DoRun(i);
        if (code == 1) return 1;
        if (code != 0) result = code;
    }
    return result;
}