//! GDI theming for real Win32 controls. No screen capture, embedded browser,
//! custom text input, inline scripting or downloaded fonts.
use super::view::{self, *};
use std::{cell::RefCell, collections::BTreeMap, ptr::null};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        UI::{Accessibility::*, Controls::*, WindowsAndMessaging::*},
    },
    core::w,
};

pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub(super) fn px(n: i32, dpi: u32) -> i32 {
    ((i64::from(n) * i64::from(dpi) + 48) / 96) as i32
}
pub(super) fn screen_rect([x, y, w, h]: Rect, dpi: u32, offset: [i32; 2]) -> RECT {
    RECT {
        left: px(x, dpi) - offset[0],
        top: px(y, dpi) - offset[1],
        right: px(x + w, dpi) - offset[0],
        bottom: px(y + h, dpi) - offset[1],
    }
}
fn bgr(rgb: Color) -> u32 {
    (rgb & 0xff) << 16 | (rgb & 0xff00) | (rgb & 0xff0000) >> 16
}

pub(super) struct Frame {
    pub page: Page,
    pub dpi: u32,
    pub offset: [i32; 2],
    fonts: [HFONT; 8],
    brushes: BTreeMap<Color, HBRUSH>,
    pub high_contrast: bool,
}
thread_local! {
    /// Touched only on the GUI thread. No mutable borrow crosses a window
    /// procedure call or a synchronous SendMessage.
    pub(super) static FRAME:RefCell<Option<Frame>>=const{RefCell::new(None)};
}

impl Drop for Frame {
    fn drop(&mut self) {
        // SAFETY: controls from this page have already been destroyed.
        unsafe {
            for font in self.fonts {
                if !font.is_null() {
                    DeleteObject(font);
                }
            }
            for brush in self.brushes.values() {
                if !brush.is_null() {
                    DeleteObject(*brush);
                }
            }
        }
    }
}
impl Frame {
    pub fn new(page: Page, dpi: u32) -> Self {
        let mut hc = HIGHCONTRASTW {
            cbSize: size_of::<HIGHCONTRASTW>() as u32,
            ..Default::default()
        };
        // SAFETY: system display preferences only. Font names are local OS fonts.
        let high_contrast = unsafe {
            SystemParametersInfoW(SPI_GETHIGHCONTRAST, hc.cbSize, (&raw mut hc).cast(), 0) != 0
                && hc.dwFlags & HCF_HIGHCONTRASTON != 0
        };
        let fonts = Font::ALL.map(|f| {
            let (height, weight, mono) = f.style();
            unsafe {
                CreateFontW(
                    -px(height, dpi),
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET.into(),
                    OUT_DEFAULT_PRECIS.into(),
                    CLIP_DEFAULT_PRECIS.into(),
                    CLEARTYPE_QUALITY.into(),
                    FF_DONTCARE.into(),
                    if mono { w!("Consolas") } else { w!("Segoe UI") },
                )
            }
        });
        let brushes = page
            .controls
            .iter()
            .map(|c| c.bg)
            .chain([WHITE, BG])
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|color| (color, unsafe { CreateSolidBrush(bgr(color)) }))
            .collect();
        Self {
            page,
            dpi,
            offset: [0, 0],
            fonts,
            brushes,
            high_contrast,
        }
    }
    pub fn font(&self, f: Font) -> HFONT {
        self.fonts[f as usize]
    }
    fn brush(&self, c: Color) -> HBRUSH {
        if self.high_contrast {
            unsafe { GetSysColorBrush(COLOR_WINDOW) }
        } else {
            self.brushes[&c]
        }
    }
    fn color(&self, c: Color, system: SYS_COLOR_INDEX) -> u32 {
        if self.high_contrast {
            unsafe { GetSysColor(system) }
        } else {
            bgr(c)
        }
    }
    fn item(&self, id: u16) -> Option<&Control> {
        self.page.controls.iter().find(|i| i.id == id)
    }
    pub fn background(&self, dc: HDC, bounds: &RECT) {
        // SAFETY: caller supplies a paint DC and matching client area.
        unsafe {
            FillRect(dc, bounds, self.brush(BG));
        }
        for Panel(r, color, radius) in &self.page.panels {
            let rect = screen_rect(*r, self.dpi, self.offset);
            let sys = if r[3] <= 1 {
                COLOR_WINDOWTEXT
            } else {
                COLOR_WINDOW
            };
            fill(dc, rect, self.color(*color, sys), px(*radius, self.dpi));
        }
        for c in &self.page.controls {
            if matches!(c.kind, Kind::Edit(_) | Kind::Text) {
                let rect = screen_rect(c.rect, self.dpi, self.offset);
                fill(
                    dc,
                    rect,
                    self.color(0x9BAFA9, COLOR_WINDOWTEXT),
                    px(6, self.dpi),
                );
                fill(
                    dc,
                    inset(rect, px(1, self.dpi)),
                    self.color(WHITE, COLOR_WINDOW),
                    px(5, self.dpi),
                );
            }
        }
    }
    pub fn ctl_color(&self, dc: HDC, child: HWND) -> Option<isize> {
        // SAFETY: CTLCOLOR messages pass an HDC and control handle.
        unsafe {
            let ctrl = self.item(GetDlgCtrlID(child) as u16)?;
            SetTextColor(dc, self.color(ctrl.fg, COLOR_WINDOWTEXT));
            SetBkColor(dc, self.color(ctrl.bg, COLOR_WINDOW));
            Some(self.brush(ctrl.bg) as isize)
        }
    }
    pub fn button(&self, dis: &DRAWITEMSTRUCT) {
        let Some(c) = self.item(dis.CtlID as u16) else {
            return;
        };
        let dc = dis.hDC;
        let active = c.bg == TEAL;
        let focus = dis.itemState & ODS_FOCUS != 0;
        let pressed = dis.itemState & ODS_SELECTED != 0;
        let outer = dis.rcItem;
        let line = if focus {
            0x277CD2
        } else if active {
            TEAL
        } else {
            0xBECBC8
        };
        let inner = if pressed {
            if active { 0x044D44 } else { PALE }
        } else {
            c.bg
        };
        let behind = if matches!(c.id, CHOOSE | CLEAR | LAST) {
            WHITE
        } else {
            BG
        };
        fill(dc, outer, self.color(behind, COLOR_WINDOW), 0);
        fill(
            dc,
            outer,
            self.color(line, COLOR_WINDOWTEXT),
            px(8, self.dpi),
        );
        let mut label = inset(outer, px(if focus { 2 } else { 1 }, self.dpi));
        fill(
            dc,
            label,
            self.color(
                inner,
                if active {
                    COLOR_HIGHLIGHT
                } else {
                    COLOR_BTNFACE
                },
            ),
            px(7, self.dpi),
        );
        let name = wide(&c.text);
        // SAFETY: all buffers and selected fonts belong to this frame.
        unsafe {
            let old = SelectObject(dc, self.font(c.font));
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(
                dc,
                self.color(
                    c.fg,
                    if active {
                        COLOR_HIGHLIGHTTEXT
                    } else {
                        COLOR_BTNTEXT
                    },
                ),
            );
            DrawTextW(
                dc,
                name.as_ptr(),
                -1,
                &mut label,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            SelectObject(dc, old);
            if focus {
                DrawFocusRect(dc, &inset(label, px(3, self.dpi)));
            }
        }
    }
}
pub fn inset(r: RECT, d: i32) -> RECT {
    RECT {
        left: r.left + d,
        top: r.top + d,
        right: r.right - d,
        bottom: r.bottom - d,
    }
}
fn fill(dc: HDC, r: RECT, color: u32, radius: i32) {
    // SAFETY: brushes are temporary, system stock objects never deleted.
    unsafe {
        let brush = CreateSolidBrush(color);
        if brush.is_null() {
            return;
        }
        if radius == 0 {
            FillRect(dc, &r, brush);
        } else {
            let pen = SelectObject(dc, GetStockObject(NULL_PEN));
            let last = SelectObject(dc, brush);
            RoundRect(
                dc,
                r.left,
                r.top,
                r.right + 1,
                r.bottom + 1,
                radius * 2,
                radius * 2,
            );
            SelectObject(dc, last);
            SelectObject(dc, pen);
        }
        DeleteObject(brush);
    }
}

pub fn paint_client(hwnd: HWND) {
    // SAFETY: BeginPaint/EndPaint pair occurs only during the window's WM_PAINT.
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(hwnd, &mut ps);
        FRAME.with_borrow(|s| {
            if let Some(f) = s {
                f.background(dc, &ps.rcPaint)
            }
        });
        EndPaint(hwnd, &ps);
    }
}
pub fn render_control(
    hwnd: HWND,
    c: &Control,
    dpi: u32,
    offset: [i32; 2],
    font: HFONT,
    high_contrast: bool,
) -> bool {
    let (class, style) = match c.kind {
        Kind::Label => (
            w!("STATIC"),
            windows_sys::Win32::System::SystemServices::SS_NOPREFIX,
        ),
        Kind::Edit(_) => (
            w!("EDIT"),
            WS_TABSTOP | ES_AUTOHSCROLL as u32 | if c.id == CODE { ES_UPPERCASE as u32 } else { 0 },
        ),
        Kind::Text => (
            w!("EDIT"),
            WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        ),
        Kind::Check(_) => (w!("BUTTON"), WS_TABSTOP | BS_AUTOCHECKBOX as u32),
        Kind::Button => (w!("BUTTON"), WS_TABSTOP | BS_OWNERDRAW as u32),
    };
    let title = wide(&c.text);
    let mut b = screen_rect(c.rect, dpi, offset);
    if matches!(c.kind, Kind::Edit(_) | Kind::Text) {
        let pad_x = px(9, dpi);
        let pad_y = if c.kind == Kind::Text {
            px(8, dpi)
        } else {
            ((b.bottom - b.top) - px(c.font.style().0 + 5, dpi)).max(2) / 2
        };
        b.left += pad_x;
        b.right -= pad_x;
        b.top += pad_y;
        b.bottom -= pad_y;
    }
    // SAFETY: all classes are system classes. Child IDs are small and unique.
    unsafe {
        let child = CreateWindowExW(
            0,
            class,
            title.as_ptr(),
            style | WS_CHILD | WS_VISIBLE,
            b.left,
            b.top,
            b.right - b.left,
            b.bottom - b.top,
            hwnd,
            c.id as usize as HMENU,
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(null()),
            null(),
        );
        if child.is_null() {
            return false;
        }
        SendMessageW(child, WM_SETFONT, font as usize, 0);
        match c.kind {
            Kind::Check(checked) => {
                if !high_contrast {
                    // Use the system checkbox glyph with the correct parent brush.
                    SetWindowTheme(child, w!(""), w!(""));
                }
                SendMessageW(child, BM_SETCHECK, usize::from(checked), 0);
            }
            Kind::Edit(n) => {
                SendMessageW(child, EM_SETLIMITTEXT, n, 0);
                SendMessageW(
                    child,
                    EM_SETMARGINS,
                    (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize,
                    0,
                );
                if c.id == view::CODE {
                    SendMessageW(child, EM_SETCUEBANNER, 1, w!("ABC123") as isize);
                }
            }
            _ => {}
        }
    }
    true
}
