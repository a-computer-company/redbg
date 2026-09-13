//! Semantic colour slots (PLAN.md §9.3).
//!
//! Colours are named by *meaning*, never by appearance, and instruction colour is chosen
//! from [`InsnClass`] rather than from mnemonic text — so an aarch64 `bl` and an x86 `call`
//! are the same colour because they are the same thing. A reader learns the palette once.

use ratatui::style::{Color, Modifier, Style};
use redbg_model::InsnClass;

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub addr: Color,
    pub addr_cursor: Color,
    /// The raw-bytes column: the dimmest slot, so it reads as marginalia (§9.2).
    pub bytes: Color,
    pub call: Color,
    pub jump: Color,
    pub ret: Color,
    pub system: Color,
    pub arith: Color,
    pub logic: Color,
    pub mov: Color,
    pub compare: Color,
    pub stack: Color,
    pub vector: Color,
    pub nop: Color,
    pub invalid: Color,
    pub operand: Color,
    pub symbol: Color,
    pub symbol_heuristic: Color,
    pub comment_auto: Color,
    pub comment_user: Color,
    pub chrome: Color,
    pub chrome_focus: Color,
    pub status: Color,
    pub cursor_bg: Color,
    pub string_text: Color,
    pub bookmark: Color,
    pub bar_bg: Color,
    pub warn: Color,
    pub error: Color,
}

impl Theme {
    /// The default dark theme.
    pub const fn dark() -> Self {
        Self {
            addr: Color::Rgb(98, 110, 126),
            addr_cursor: Color::Rgb(198, 208, 224),
            bytes: Color::Rgb(72, 82, 96),
            call: Color::Rgb(122, 186, 255),
            jump: Color::Rgb(226, 178, 106),
            ret: Color::Rgb(226, 126, 126),
            system: Color::Rgb(214, 130, 214),
            arith: Color::Rgb(168, 200, 160),
            logic: Color::Rgb(160, 192, 184),
            mov: Color::Rgb(186, 194, 206),
            compare: Color::Rgb(198, 186, 148),
            stack: Color::Rgb(150, 176, 196),
            vector: Color::Rgb(150, 170, 210),
            nop: Color::Rgb(92, 102, 116),
            invalid: Color::Rgb(220, 100, 100),
            operand: Color::Rgb(158, 168, 182),
            symbol: Color::Rgb(146, 214, 170),
            symbol_heuristic: Color::Rgb(110, 150, 126),
            comment_auto: Color::Rgb(104, 118, 132),
            comment_user: Color::Rgb(168, 160, 120),
            chrome: Color::Rgb(70, 80, 94),
            chrome_focus: Color::Rgb(122, 186, 255),
            status: Color::Rgb(140, 152, 168),
            cursor_bg: Color::Rgb(38, 46, 58),
            string_text: Color::Rgb(198, 186, 148),
            bookmark: Color::Rgb(232, 170, 90),
            bar_bg: Color::Rgb(28, 34, 44),
            warn: Color::Rgb(226, 178, 106),
            error: Color::Rgb(226, 110, 110),
        }
    }

    /// Colour for an instruction class. This is the whole consistency rule in one function.
    pub const fn for_class(&self, class: InsnClass) -> Color {
        match class {
            InsnClass::Call => self.call,
            InsnClass::Jump => self.jump,
            InsnClass::Return => self.ret,
            InsnClass::System => self.system,
            InsnClass::Arithmetic => self.arith,
            InsnClass::Logic => self.logic,
            InsnClass::Move => self.mov,
            InsnClass::Compare => self.compare,
            InsnClass::Stack => self.stack,
            InsnClass::Vector => self.vector,
            InsnClass::Nop => self.nop,
            InsnClass::Invalid => self.invalid,
            InsnClass::Other => self.operand,
        }
    }

    /// Colour for a mnemonic that has not been decoded, from its spelling alone.
    ///
    /// For text the user is still typing, where there is no instruction to classify yet.
    /// It only has to agree with `for_class` on the common cases — a `bl` should look like
    /// a call while it is being written, the way it will once it is.
    pub fn for_mnemonic(&self, mnemonic: &str) -> Color {
        let m = mnemonic.trim().to_ascii_lowercase();
        let starts = |p: &str| m.starts_with(p);
        if starts("call") || starts("bl") {
            self.call
        } else if starts("ret") || starts("leave") {
            self.ret
        } else if starts("j") || starts("b.") || m == "b" || starts("cb") || starts("tb") {
            self.jump
        } else if starts("cmp") || starts("cmn") || starts("test") || starts("tst") {
            self.compare
        } else if starts("push") || starts("pop") || starts("stp") || starts("ldp") {
            self.stack
        } else if starts("mov") || starts("ldr") || starts("str") || starts("lea") {
            self.mov
        } else if starts("add") || starts("sub") || starts("mul") || starts("div") {
            self.arith
        } else if starts("and") || starts("orr") || starts("eor") || starts("xor") {
            self.logic
        } else if starts("nop") {
            self.nop
        } else if starts("svc") || starts("syscall") || starts("int") {
            self.system
        } else {
            self.operand
        }
    }

    pub fn mnemonic_style(&self, class: InsnClass) -> Style {
        let style = Style::default().fg(self.for_class(class));
        // Control flow is what the eye scans for, so it gets the extra weight.
        if class.is_control_flow() {
            style.add_modifier(Modifier::BOLD)
        } else {
            style
        }
    }

    /// Colour for a reference kind, consistent everywhere references are listed.
    pub const fn for_ref_kind(&self, kind: redbg_model::RefKind) -> Color {
        match kind {
            redbg_model::RefKind::Call => self.call,
            redbg_model::RefKind::Jump => self.jump,
            redbg_model::RefKind::Read | redbg_model::RefKind::Write => self.mov,
            redbg_model::RefKind::Pointer => self.string_text,
        }
    }

    pub fn border(&self, focused: bool) -> Style {
        Style::default().fg(if focused {
            self.chrome_focus
        } else {
            self.chrome
        })
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::dark()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_a_colour() {
        let t = Theme::dark();
        // If a class were missing the match would not compile, but this also pins the
        // property that control flow is visually distinct from data movement.
        assert_ne!(t.for_class(InsnClass::Call), t.for_class(InsnClass::Move));
        assert_ne!(t.for_class(InsnClass::Jump), t.for_class(InsnClass::Call));
        assert_ne!(t.for_class(InsnClass::Return), t.for_class(InsnClass::Nop));
    }

    #[test]
    fn control_flow_is_bold() {
        let t = Theme::dark();
        assert!(
            t.mnemonic_style(InsnClass::Call)
                .add_modifier
                .contains(Modifier::BOLD)
        );
        assert!(
            !t.mnemonic_style(InsnClass::Move)
                .add_modifier
                .contains(Modifier::BOLD)
        );
    }

    #[test]
    fn bytes_column_is_dimmer_than_addresses() {
        // The bytes column must recede; if it competes with the address column the listing
        // becomes noise (§9.2).
        let t = Theme::dark();
        let lum = |c: Color| match c {
            Color::Rgb(r, g, b) => u32::from(r) + u32::from(g) + u32::from(b),
            _ => 0,
        };
        assert!(lum(t.bytes) < lum(t.addr));
        assert!(lum(t.addr) < lum(t.addr_cursor));
    }
}
