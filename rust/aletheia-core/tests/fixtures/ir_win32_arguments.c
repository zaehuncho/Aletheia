typedef struct { long left, top, right, bottom; } Rect;
typedef unsigned short WChar;

__declspec(dllimport) int DrawTextW(void *, const WChar *, int, Rect *, unsigned);
__declspec(dllimport) int MessageBoxW(void *, const WChar *, const WChar *, unsigned);

#define DT_CENTER 0x01u
#define DT_SINGLELINE 0x20u
#define DT_CALCRECT 0x400u
#define MB_YESNO 0x04u
#define MB_ICONEXCLAMATION 0x30u
#define MB_DEFBUTTON2 0x100u
#define MB_TOPMOST 0x40000u

__declspec(dllexport) int draw_known(void *dc, const WChar *text, Rect *bounds) {
    return DrawTextW(dc, text, -1, bounds, DT_CENTER | DT_SINGLELINE | DT_CALCRECT) + 1;
}

__declspec(dllexport) int draw_unknown(void *dc, const WChar *text, Rect *bounds, unsigned format) {
    return DrawTextW(dc, text, -1, bounds, format) + 1;
}

__declspec(dllexport) int draw_choice(void *dc, const WChar *text, Rect *bounds, int single_line) {
    unsigned format = single_line ? DT_SINGLELINE : DT_CALCRECT;
    return DrawTextW(dc, text, -1, bounds, format) + 1;
}

__declspec(dllexport) int message_known(void *window, const WChar *text, const WChar *caption) {
    return MessageBoxW(window, text, caption, MB_ICONEXCLAMATION) + 1;
}

__declspec(dllexport) int message_grouped(void *window, const WChar *text, const WChar *caption) {
    return MessageBoxW(window, text, caption, MB_YESNO | MB_ICONEXCLAMATION | MB_DEFBUTTON2 | MB_TOPMOST) + 1;
}
