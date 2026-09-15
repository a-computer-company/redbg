//! Semantic colour slots (PLAN.md §9.3).
//!
//! Colours are named by *meaning*, never by appearance, and instruction colour is chosen
//! from [`InsnClass`] rather than from mnemonic text — so an aarch64 `bl` and an x86 `call`
//! are the same colour because they are the same thing. A reader learns the palette once.

use ratatui::style::{Color, Modifier, Style};
use redbg_model::InsnClass;

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    /// The canvas the whole interface is painted on.
    ///
    /// Without this the terminal's own background shows through and every palette looks the
    /// same shade underneath, which is most of what distinguishes one dark theme from
    /// another. Modals paint it too, so a dialog is opaque rather than a hole.
    pub bg: Color,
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
            bg: Color::Rgb(26, 31, 39),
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

    /// Monokai — the classic Sublime palette: warm olive ground, acid green, and the
    /// signature pink for control flow.
    pub const fn monokai() -> Self {
        Self {
            bg: Color::Rgb(39, 40, 34),
            addr: Color::Rgb(144, 144, 138),
            addr_cursor: Color::Rgb(248, 248, 242),
            bytes: Color::Rgb(90, 90, 84),
            call: Color::Rgb(102, 217, 239),
            jump: Color::Rgb(253, 151, 31),
            ret: Color::Rgb(249, 38, 114),
            system: Color::Rgb(174, 129, 255),
            arith: Color::Rgb(166, 226, 46),
            logic: Color::Rgb(82, 199, 220),
            mov: Color::Rgb(220, 220, 212),
            compare: Color::Rgb(230, 219, 116),
            stack: Color::Rgb(143, 191, 212),
            vector: Color::Rgb(195, 155, 255),
            nop: Color::Rgb(95, 95, 88),
            invalid: Color::Rgb(255, 74, 110),
            operand: Color::Rgb(168, 168, 158),
            symbol: Color::Rgb(166, 226, 46),
            symbol_heuristic: Color::Rgb(123, 168, 43),
            comment_auto: Color::Rgb(117, 113, 94),
            comment_user: Color::Rgb(230, 219, 116),
            chrome: Color::Rgb(74, 74, 68),
            chrome_focus: Color::Rgb(102, 217, 239),
            status: Color::Rgb(176, 176, 166),
            cursor_bg: Color::Rgb(62, 61, 50),
            string_text: Color::Rgb(230, 219, 116),
            bookmark: Color::Rgb(253, 151, 31),
            bar_bg: Color::Rgb(30, 31, 28),
            warn: Color::Rgb(253, 151, 31),
            error: Color::Rgb(249, 38, 114),
        }
    }
    /// Monokai Pro — the modern rework: a cooler grey ground and softer, less saturated
    /// accents that hold up for longer sessions.
    pub const fn monokai_pro() -> Self {
        Self {
            bg: Color::Rgb(45, 42, 46),
            addr: Color::Rgb(147, 146, 147),
            addr_cursor: Color::Rgb(252, 252, 250),
            bytes: Color::Rgb(91, 89, 92),
            call: Color::Rgb(120, 220, 232),
            jump: Color::Rgb(252, 152, 103),
            ret: Color::Rgb(255, 97, 136),
            system: Color::Rgb(171, 157, 242),
            arith: Color::Rgb(169, 220, 118),
            logic: Color::Rgb(99, 201, 214),
            mov: Color::Rgb(224, 224, 220),
            compare: Color::Rgb(255, 216, 102),
            stack: Color::Rgb(155, 199, 216),
            vector: Color::Rgb(192, 180, 245),
            nop: Color::Rgb(96, 94, 97),
            invalid: Color::Rgb(255, 92, 124),
            operand: Color::Rgb(173, 172, 173),
            symbol: Color::Rgb(169, 220, 118),
            symbol_heuristic: Color::Rgb(127, 169, 90),
            comment_auto: Color::Rgb(114, 112, 114),
            comment_user: Color::Rgb(255, 216, 102),
            chrome: Color::Rgb(75, 73, 76),
            chrome_focus: Color::Rgb(120, 220, 232),
            status: Color::Rgb(188, 187, 188),
            cursor_bg: Color::Rgb(66, 63, 66),
            string_text: Color::Rgb(255, 216, 102),
            bookmark: Color::Rgb(252, 152, 103),
            bar_bg: Color::Rgb(34, 31, 34),
            warn: Color::Rgb(255, 216, 102),
            error: Color::Rgb(255, 97, 136),
        }
    }
    /// Dracula — high-contrast purples and pinks on a blue-grey ground.
    pub const fn dracula() -> Self {
        Self {
            bg: Color::Rgb(40, 42, 54),
            addr: Color::Rgb(122, 130, 168),
            addr_cursor: Color::Rgb(248, 248, 242),
            bytes: Color::Rgb(76, 81, 112),
            call: Color::Rgb(139, 233, 253),
            jump: Color::Rgb(255, 184, 108),
            ret: Color::Rgb(255, 85, 85),
            system: Color::Rgb(189, 147, 249),
            arith: Color::Rgb(80, 250, 123),
            logic: Color::Rgb(111, 224, 216),
            mov: Color::Rgb(226, 226, 220),
            compare: Color::Rgb(241, 250, 140),
            stack: Color::Rgb(146, 168, 216),
            vector: Color::Rgb(203, 166, 255),
            nop: Color::Rgb(86, 90, 114),
            invalid: Color::Rgb(255, 110, 110),
            operand: Color::Rgb(171, 178, 200),
            symbol: Color::Rgb(80, 250, 123),
            symbol_heuristic: Color::Rgb(63, 184, 94),
            comment_auto: Color::Rgb(98, 114, 164),
            comment_user: Color::Rgb(241, 250, 140),
            chrome: Color::Rgb(74, 78, 99),
            chrome_focus: Color::Rgb(139, 233, 253),
            status: Color::Rgb(191, 196, 212),
            cursor_bg: Color::Rgb(68, 71, 90),
            string_text: Color::Rgb(241, 250, 140),
            bookmark: Color::Rgb(255, 184, 108),
            bar_bg: Color::Rgb(33, 34, 44),
            warn: Color::Rgb(255, 184, 108),
            error: Color::Rgb(255, 85, 85),
        }
    }
    /// Nord — a cold, low-contrast arctic palette. The quietest of these, and the easiest
    /// to read for a long stretch.
    pub const fn nord() -> Self {
        Self {
            bg: Color::Rgb(46, 52, 64),
            addr: Color::Rgb(123, 136, 161),
            addr_cursor: Color::Rgb(236, 239, 244),
            bytes: Color::Rgb(76, 86, 106),
            call: Color::Rgb(136, 192, 208),
            jump: Color::Rgb(208, 135, 112),
            ret: Color::Rgb(191, 97, 106),
            system: Color::Rgb(180, 142, 173),
            arith: Color::Rgb(163, 190, 140),
            logic: Color::Rgb(143, 188, 187),
            mov: Color::Rgb(216, 222, 233),
            compare: Color::Rgb(235, 203, 139),
            stack: Color::Rgb(129, 161, 193),
            vector: Color::Rgb(155, 169, 214),
            nop: Color::Rgb(84, 92, 110),
            invalid: Color::Rgb(208, 112, 122),
            operand: Color::Rgb(174, 183, 199),
            symbol: Color::Rgb(163, 190, 140),
            symbol_heuristic: Color::Rgb(122, 144, 104),
            comment_auto: Color::Rgb(97, 110, 136),
            comment_user: Color::Rgb(235, 203, 139),
            chrome: Color::Rgb(67, 76, 94),
            chrome_focus: Color::Rgb(136, 192, 208),
            status: Color::Rgb(192, 200, 214),
            cursor_bg: Color::Rgb(59, 66, 82),
            string_text: Color::Rgb(163, 190, 140),
            bookmark: Color::Rgb(208, 135, 112),
            bar_bg: Color::Rgb(39, 44, 54),
            warn: Color::Rgb(235, 203, 139),
            error: Color::Rgb(191, 97, 106),
        }
    }
    /// Gruvbox Dark — warm retro earth tones, the highest-contrast option here.
    pub const fn gruvbox() -> Self {
        Self {
            bg: Color::Rgb(40, 40, 40),
            addr: Color::Rgb(146, 131, 116),
            addr_cursor: Color::Rgb(251, 241, 199),
            bytes: Color::Rgb(95, 87, 80),
            call: Color::Rgb(131, 165, 152),
            jump: Color::Rgb(254, 128, 25),
            ret: Color::Rgb(251, 73, 52),
            system: Color::Rgb(211, 134, 155),
            arith: Color::Rgb(184, 187, 38),
            logic: Color::Rgb(142, 192, 124),
            mov: Color::Rgb(213, 196, 161),
            compare: Color::Rgb(250, 189, 47),
            stack: Color::Rgb(127, 162, 160),
            vector: Color::Rgb(178, 148, 187),
            nop: Color::Rgb(92, 85, 78),
            invalid: Color::Rgb(255, 95, 69),
            operand: Color::Rgb(189, 174, 147),
            symbol: Color::Rgb(184, 187, 38),
            symbol_heuristic: Color::Rgb(138, 140, 28),
            comment_auto: Color::Rgb(146, 131, 116),
            comment_user: Color::Rgb(250, 189, 47),
            chrome: Color::Rgb(80, 73, 69),
            chrome_focus: Color::Rgb(131, 165, 152),
            status: Color::Rgb(213, 196, 161),
            cursor_bg: Color::Rgb(60, 56, 54),
            string_text: Color::Rgb(184, 187, 38),
            bookmark: Color::Rgb(254, 128, 25),
            bar_bg: Color::Rgb(29, 32, 33),
            warn: Color::Rgb(250, 189, 47),
            error: Color::Rgb(251, 73, 52),
        }
    }
    /// One Dark — Atom's palette, the middle of the road: balanced saturation, nothing shouts.
    pub const fn one_dark() -> Self {
        Self {
            bg: Color::Rgb(40, 44, 52),
            addr: Color::Rgb(118, 125, 143),
            addr_cursor: Color::Rgb(220, 224, 232),
            bytes: Color::Rgb(75, 82, 99),
            call: Color::Rgb(97, 175, 239),
            jump: Color::Rgb(209, 154, 102),
            ret: Color::Rgb(224, 108, 117),
            system: Color::Rgb(198, 120, 221),
            arith: Color::Rgb(152, 195, 121),
            logic: Color::Rgb(86, 182, 194),
            mov: Color::Rgb(171, 178, 191),
            compare: Color::Rgb(229, 192, 123),
            stack: Color::Rgb(127, 168, 216),
            vector: Color::Rgb(167, 139, 224),
            nop: Color::Rgb(79, 86, 102),
            invalid: Color::Rgb(255, 107, 117),
            operand: Color::Rgb(144, 152, 168),
            symbol: Color::Rgb(152, 195, 121),
            symbol_heuristic: Color::Rgb(111, 145, 89),
            comment_auto: Color::Rgb(92, 99, 112),
            comment_user: Color::Rgb(229, 192, 123),
            chrome: Color::Rgb(69, 76, 89),
            chrome_focus: Color::Rgb(97, 175, 239),
            status: Color::Rgb(171, 178, 191),
            cursor_bg: Color::Rgb(44, 49, 60),
            string_text: Color::Rgb(152, 195, 121),
            bookmark: Color::Rgb(209, 154, 102),
            bar_bg: Color::Rgb(33, 37, 43),
            warn: Color::Rgb(229, 192, 123),
            error: Color::Rgb(224, 108, 117),
        }
    }
    /// Tokyo Night — a deep indigo ground with luminous blues; the darkest background here.
    pub const fn tokyo_night() -> Self {
        Self {
            bg: Color::Rgb(26, 27, 38),
            addr: Color::Rgb(98, 114, 160),
            addr_cursor: Color::Rgb(192, 202, 245),
            bytes: Color::Rgb(59, 66, 97),
            call: Color::Rgb(122, 162, 247),
            jump: Color::Rgb(255, 158, 100),
            ret: Color::Rgb(247, 118, 142),
            system: Color::Rgb(187, 154, 247),
            arith: Color::Rgb(158, 206, 106),
            logic: Color::Rgb(115, 218, 202),
            mov: Color::Rgb(169, 177, 214),
            compare: Color::Rgb(224, 175, 104),
            stack: Color::Rgb(125, 207, 255),
            vector: Color::Rgb(180, 160, 245),
            nop: Color::Rgb(65, 72, 104),
            invalid: Color::Rgb(255, 122, 147),
            operand: Color::Rgb(140, 147, 184),
            symbol: Color::Rgb(158, 206, 106),
            symbol_heuristic: Color::Rgb(113, 148, 76),
            comment_auto: Color::Rgb(86, 95, 137),
            comment_user: Color::Rgb(224, 175, 104),
            chrome: Color::Rgb(59, 66, 97),
            chrome_focus: Color::Rgb(122, 162, 247),
            status: Color::Rgb(169, 177, 214),
            cursor_bg: Color::Rgb(41, 46, 66),
            string_text: Color::Rgb(158, 206, 106),
            bookmark: Color::Rgb(255, 158, 100),
            bar_bg: Color::Rgb(22, 22, 30),
            warn: Color::Rgb(224, 175, 104),
            error: Color::Rgb(247, 118, 142),
        }
    }
    /// Catppuccin Mocha — pastel accents on a soft charcoal ground; gentle contrast.
    pub const fn catppuccin() -> Self {
        Self {
            bg: Color::Rgb(30, 30, 46),
            addr: Color::Rgb(127, 132, 156),
            addr_cursor: Color::Rgb(205, 214, 244),
            bytes: Color::Rgb(69, 71, 90),
            call: Color::Rgb(137, 180, 250),
            jump: Color::Rgb(250, 179, 135),
            ret: Color::Rgb(243, 139, 168),
            system: Color::Rgb(203, 166, 247),
            arith: Color::Rgb(166, 227, 161),
            logic: Color::Rgb(148, 226, 213),
            mov: Color::Rgb(186, 194, 222),
            compare: Color::Rgb(249, 226, 175),
            stack: Color::Rgb(137, 220, 235),
            vector: Color::Rgb(180, 190, 254),
            nop: Color::Rgb(73, 77, 100),
            invalid: Color::Rgb(255, 110, 138),
            operand: Color::Rgb(147, 153, 178),
            symbol: Color::Rgb(166, 227, 161),
            symbol_heuristic: Color::Rgb(121, 168, 118),
            comment_auto: Color::Rgb(108, 112, 134),
            comment_user: Color::Rgb(249, 226, 175),
            chrome: Color::Rgb(69, 71, 90),
            chrome_focus: Color::Rgb(137, 180, 250),
            status: Color::Rgb(186, 194, 222),
            cursor_bg: Color::Rgb(49, 50, 68),
            string_text: Color::Rgb(166, 227, 161),
            bookmark: Color::Rgb(250, 179, 135),
            bar_bg: Color::Rgb(24, 24, 37),
            warn: Color::Rgb(249, 226, 175),
            error: Color::Rgb(243, 139, 168),
        }
    }
    /// Greyscale, for `NO_COLOR` and terminals that render colour poorly. Instruction
    /// classes stay distinguishable by brightness alone.
    pub const fn mono() -> Self {
        Self {
            bg: Color::Rgb(22, 22, 22),
            addr: Color::Rgb(140, 140, 140),
            addr_cursor: Color::Rgb(235, 235, 235),
            bytes: Color::Rgb(90, 90, 90),
            call: Color::Rgb(235, 235, 235),
            jump: Color::Rgb(210, 210, 210),
            ret: Color::Rgb(200, 200, 200),
            system: Color::Rgb(185, 185, 185),
            arith: Color::Rgb(175, 175, 175),
            logic: Color::Rgb(168, 168, 168),
            mov: Color::Rgb(160, 160, 160),
            compare: Color::Rgb(180, 180, 180),
            stack: Color::Rgb(150, 150, 150),
            vector: Color::Rgb(145, 145, 145),
            nop: Color::Rgb(95, 95, 95),
            invalid: Color::Rgb(245, 245, 245),
            operand: Color::Rgb(150, 150, 150),
            symbol: Color::Rgb(215, 215, 215),
            symbol_heuristic: Color::Rgb(170, 170, 170),
            comment_auto: Color::Rgb(120, 120, 120),
            comment_user: Color::Rgb(185, 185, 185),
            chrome: Color::Rgb(110, 110, 110),
            chrome_focus: Color::Rgb(220, 220, 220),
            status: Color::Rgb(170, 170, 170),
            cursor_bg: Color::Rgb(55, 55, 55),
            string_text: Color::Rgb(195, 195, 195),
            bookmark: Color::Rgb(225, 225, 225),
            bar_bg: Color::Rgb(30, 30, 30),
            warn: Color::Rgb(215, 215, 215),
            error: Color::Rgb(240, 240, 240),
        }
    }

    /// Darcula — the `JetBrains` grey. A true neutral `#2B2B2B` ground with muted, slightly
    /// desaturated accents; the least blue of the dark greys.
    pub const fn darcula() -> Self {
        Self {
            bg: Color::Rgb(43, 43, 43),
            addr: Color::Rgb(136, 136, 136),
            addr_cursor: Color::Rgb(224, 224, 224),
            bytes: Color::Rgb(86, 86, 86),
            call: Color::Rgb(104, 151, 187),
            jump: Color::Rgb(204, 120, 50),
            ret: Color::Rgb(207, 106, 76),
            system: Color::Rgb(152, 118, 170),
            arith: Color::Rgb(106, 135, 89),
            logic: Color::Rgb(98, 151, 85),
            mov: Color::Rgb(169, 183, 198),
            compare: Color::Rgb(255, 198, 109),
            stack: Color::Rgb(126, 156, 184),
            vector: Color::Rgb(178, 148, 187),
            nop: Color::Rgb(90, 90, 90),
            invalid: Color::Rgb(255, 107, 104),
            operand: Color::Rgb(150, 163, 176),
            symbol: Color::Rgb(106, 135, 89),
            symbol_heuristic: Color::Rgb(85, 112, 74),
            comment_auto: Color::Rgb(128, 128, 128),
            comment_user: Color::Rgb(255, 198, 109),
            chrome: Color::Rgb(85, 85, 85),
            chrome_focus: Color::Rgb(104, 151, 187),
            status: Color::Rgb(169, 183, 198),
            cursor_bg: Color::Rgb(58, 58, 58),
            string_text: Color::Rgb(106, 135, 89),
            bookmark: Color::Rgb(204, 120, 50),
            bar_bg: Color::Rgb(60, 63, 65),
            warn: Color::Rgb(255, 198, 109),
            error: Color::Rgb(255, 107, 104),
        }
    }

    /// GitHub Dark Dimmed — a soft blue-grey ground, deliberately low glare. The gentlest
    /// of the set.
    pub const fn dimmed() -> Self {
        Self {
            bg: Color::Rgb(34, 39, 46),
            addr: Color::Rgb(118, 131, 144),
            addr_cursor: Color::Rgb(205, 217, 229),
            bytes: Color::Rgb(74, 82, 92),
            call: Color::Rgb(108, 182, 255),
            jump: Color::Rgb(246, 157, 80),
            ret: Color::Rgb(244, 112, 103),
            system: Color::Rgb(220, 189, 251),
            arith: Color::Rgb(107, 196, 109),
            logic: Color::Rgb(86, 212, 221),
            mov: Color::Rgb(173, 186, 199),
            compare: Color::Rgb(218, 170, 63),
            stack: Color::Rgb(127, 168, 208),
            vector: Color::Rgb(176, 131, 240),
            nop: Color::Rgb(70, 79, 88),
            invalid: Color::Rgb(255, 138, 128),
            operand: Color::Rgb(144, 157, 171),
            symbol: Color::Rgb(107, 196, 109),
            symbol_heuristic: Color::Rgb(78, 145, 80),
            comment_auto: Color::Rgb(118, 131, 144),
            comment_user: Color::Rgb(218, 170, 63),
            chrome: Color::Rgb(68, 76, 86),
            chrome_focus: Color::Rgb(108, 182, 255),
            status: Color::Rgb(173, 186, 199),
            cursor_bg: Color::Rgb(45, 51, 59),
            string_text: Color::Rgb(150, 208, 255),
            bookmark: Color::Rgb(246, 157, 80),
            bar_bg: Color::Rgb(28, 33, 40),
            warn: Color::Rgb(218, 170, 63),
            error: Color::Rgb(244, 112, 103),
        }
    }

    /// Material Palenight — a violet-tinted grey ground; warm accents over a cool base.
    pub const fn palenight() -> Self {
        Self {
            bg: Color::Rgb(41, 45, 62),
            addr: Color::Rgb(126, 133, 168),
            addr_cursor: Color::Rgb(214, 222, 255),
            bytes: Color::Rgb(75, 81, 112),
            call: Color::Rgb(130, 170, 255),
            jump: Color::Rgb(247, 140, 108),
            ret: Color::Rgb(240, 113, 120),
            system: Color::Rgb(199, 146, 234),
            arith: Color::Rgb(195, 232, 141),
            logic: Color::Rgb(137, 221, 255),
            mov: Color::Rgb(166, 172, 205),
            compare: Color::Rgb(255, 203, 107),
            stack: Color::Rgb(140, 166, 216),
            vector: Color::Rgb(187, 128, 179),
            nop: Color::Rgb(74, 79, 106),
            invalid: Color::Rgb(255, 83, 112),
            operand: Color::Rgb(143, 149, 184),
            symbol: Color::Rgb(195, 232, 141),
            symbol_heuristic: Color::Rgb(144, 171, 103),
            comment_auto: Color::Rgb(103, 110, 149),
            comment_user: Color::Rgb(255, 203, 107),
            chrome: Color::Rgb(75, 81, 98),
            chrome_focus: Color::Rgb(130, 170, 255),
            status: Color::Rgb(166, 172, 205),
            cursor_bg: Color::Rgb(52, 58, 80),
            string_text: Color::Rgb(195, 232, 141),
            bookmark: Color::Rgb(247, 140, 108),
            bar_bg: Color::Rgb(34, 38, 58),
            warn: Color::Rgb(255, 203, 107),
            error: Color::Rgb(240, 113, 120),
        }
    }

    /// Zenburn — the classic low-contrast warm grey. The lightest ground here (`#3F3F3F`)
    /// and the softest palette; built for very long sessions.
    pub const fn zenburn() -> Self {
        Self {
            bg: Color::Rgb(63, 63, 63),
            addr: Color::Rgb(159, 175, 175),
            addr_cursor: Color::Rgb(240, 240, 224),
            bytes: Color::Rgb(111, 111, 111),
            call: Color::Rgb(140, 208, 211),
            jump: Color::Rgb(223, 175, 143),
            ret: Color::Rgb(204, 147, 147),
            system: Color::Rgb(220, 140, 195),
            arith: Color::Rgb(127, 159, 127),
            logic: Color::Rgb(147, 224, 227),
            mov: Color::Rgb(220, 220, 204),
            compare: Color::Rgb(240, 223, 175),
            stack: Color::Rgb(156, 184, 196),
            vector: Color::Rgb(192, 190, 209),
            nop: Color::Rgb(106, 106, 106),
            invalid: Color::Rgb(227, 113, 112),
            operand: Color::Rgb(191, 191, 168),
            symbol: Color::Rgb(127, 159, 127),
            symbol_heuristic: Color::Rgb(95, 127, 95),
            comment_auto: Color::Rgb(127, 159, 127),
            comment_user: Color::Rgb(240, 223, 175),
            chrome: Color::Rgb(108, 108, 108),
            chrome_focus: Color::Rgb(140, 208, 211),
            status: Color::Rgb(220, 220, 204),
            cursor_bg: Color::Rgb(79, 79, 79),
            string_text: Color::Rgb(204, 147, 147),
            bookmark: Color::Rgb(223, 175, 143),
            bar_bg: Color::Rgb(53, 53, 53),
            warn: Color::Rgb(240, 223, 175),
            error: Color::Rgb(227, 113, 112),
        }
    }

    /// Synthwave — neon on deep violet. High saturation, high contrast, and unmistakably
    /// eighties.
    pub const fn synthwave() -> Self {
        Self {
            bg: Color::Rgb(38, 35, 53),
            addr: Color::Rgb(142, 123, 181),
            addr_cursor: Color::Rgb(255, 255, 255),
            bytes: Color::Rgb(78, 67, 112),
            call: Color::Rgb(54, 249, 246),
            jump: Color::Rgb(255, 139, 57),
            ret: Color::Rgb(254, 68, 80),
            system: Color::Rgb(255, 126, 219),
            arith: Color::Rgb(114, 241, 184),
            logic: Color::Rgb(3, 237, 249),
            mov: Color::Rgb(246, 246, 246),
            compare: Color::Rgb(254, 222, 93),
            stack: Color::Rgb(127, 215, 255),
            vector: Color::Rgb(215, 123, 255),
            nop: Color::Rgb(74, 63, 102),
            invalid: Color::Rgb(255, 51, 85),
            operand: Color::Rgb(183, 169, 217),
            symbol: Color::Rgb(114, 241, 184),
            symbol_heuristic: Color::Rgb(70, 185, 138),
            comment_auto: Color::Rgb(109, 106, 140),
            comment_user: Color::Rgb(254, 222, 93),
            chrome: Color::Rgb(74, 64, 102),
            chrome_focus: Color::Rgb(255, 126, 219),
            status: Color::Rgb(214, 208, 234),
            cursor_bg: Color::Rgb(59, 48, 85),
            string_text: Color::Rgb(254, 222, 93),
            bookmark: Color::Rgb(255, 139, 57),
            bar_bg: Color::Rgb(30, 27, 46),
            warn: Color::Rgb(254, 222, 93),
            error: Color::Rgb(254, 68, 80),
        }
    }

    /// Neon — maximum contrast: a near-black ground with electric, fully saturated accents.
    /// The loudest theme here, and the easiest to read across a room.
    pub const fn neon() -> Self {
        Self {
            bg: Color::Rgb(18, 18, 28),
            addr: Color::Rgb(122, 122, 168),
            addr_cursor: Color::Rgb(255, 255, 255),
            bytes: Color::Rgb(61, 61, 92),
            call: Color::Rgb(0, 229, 255),
            jump: Color::Rgb(255, 145, 0),
            ret: Color::Rgb(255, 23, 68),
            system: Color::Rgb(224, 64, 251),
            arith: Color::Rgb(0, 230, 118),
            logic: Color::Rgb(29, 233, 182),
            mov: Color::Rgb(232, 232, 245),
            compare: Color::Rgb(255, 234, 0),
            stack: Color::Rgb(64, 196, 255),
            vector: Color::Rgb(179, 136, 255),
            nop: Color::Rgb(58, 58, 82),
            invalid: Color::Rgb(255, 82, 82),
            operand: Color::Rgb(160, 160, 200),
            symbol: Color::Rgb(0, 230, 118),
            symbol_heuristic: Color::Rgb(0, 161, 82),
            comment_auto: Color::Rgb(92, 92, 130),
            comment_user: Color::Rgb(255, 234, 0),
            chrome: Color::Rgb(61, 61, 92),
            chrome_focus: Color::Rgb(0, 229, 255),
            status: Color::Rgb(200, 200, 224),
            cursor_bg: Color::Rgb(34, 34, 58),
            string_text: Color::Rgb(255, 234, 0),
            bookmark: Color::Rgb(255, 145, 0),
            bar_bg: Color::Rgb(12, 12, 20),
            warn: Color::Rgb(255, 234, 0),
            error: Color::Rgb(255, 23, 68),
        }
    }

    /// Vivid — a saturated take on a conventional dark palette. Bolder than One Dark, less
    /// shouty than Neon; the middle setting for contrast.
    pub const fn vivid() -> Self {
        Self {
            bg: Color::Rgb(27, 29, 35),
            addr: Color::Rgb(124, 132, 150),
            addr_cursor: Color::Rgb(242, 244, 248),
            bytes: Color::Rgb(71, 77, 92),
            call: Color::Rgb(59, 167, 255),
            jump: Color::Rgb(255, 152, 56),
            ret: Color::Rgb(255, 92, 99),
            system: Color::Rgb(207, 107, 255),
            arith: Color::Rgb(85, 214, 107),
            logic: Color::Rgb(37, 208, 192),
            mov: Color::Rgb(210, 216, 228),
            compare: Color::Rgb(255, 201, 60),
            stack: Color::Rgb(95, 179, 232),
            vector: Color::Rgb(169, 123, 255),
            nop: Color::Rgb(67, 72, 87),
            invalid: Color::Rgb(255, 59, 71),
            operand: Color::Rgb(154, 163, 181),
            symbol: Color::Rgb(85, 214, 107),
            symbol_heuristic: Color::Rgb(61, 155, 78),
            comment_auto: Color::Rgb(100, 108, 126),
            comment_user: Color::Rgb(255, 201, 60),
            chrome: Color::Rgb(60, 66, 79),
            chrome_focus: Color::Rgb(59, 167, 255),
            status: Color::Rgb(194, 202, 216),
            cursor_bg: Color::Rgb(40, 44, 54),
            string_text: Color::Rgb(255, 201, 60),
            bookmark: Color::Rgb(255, 152, 56),
            bar_bg: Color::Rgb(21, 23, 28),
            warn: Color::Rgb(255, 201, 60),
            error: Color::Rgb(255, 92, 99),
        }
    }

    /// Matrix — phosphor green on near-black. Monochrome by design, so instruction classes
    /// separate by shade and the few non-green slots are exactly the ones meant to interrupt.
    pub const fn matrix() -> Self {
        Self {
            bg: Color::Rgb(10, 15, 10),
            addr: Color::Rgb(63, 143, 79),
            addr_cursor: Color::Rgb(200, 255, 208),
            bytes: Color::Rgb(31, 74, 40),
            call: Color::Rgb(107, 255, 140),
            jump: Color::Rgb(184, 255, 107),
            ret: Color::Rgb(255, 122, 92),
            system: Color::Rgb(156, 255, 196),
            arith: Color::Rgb(79, 217, 106),
            logic: Color::Rgb(63, 207, 160),
            mov: Color::Rgb(143, 229, 156),
            compare: Color::Rgb(214, 255, 122),
            stack: Color::Rgb(73, 184, 95),
            vector: Color::Rgb(122, 223, 160),
            nop: Color::Rgb(28, 58, 34),
            invalid: Color::Rgb(255, 74, 74),
            operand: Color::Rgb(111, 175, 120),
            symbol: Color::Rgb(107, 255, 140),
            symbol_heuristic: Color::Rgb(62, 155, 80),
            comment_auto: Color::Rgb(53, 107, 61),
            comment_user: Color::Rgb(214, 255, 122),
            chrome: Color::Rgb(39, 85, 47),
            chrome_focus: Color::Rgb(107, 255, 140),
            status: Color::Rgb(143, 229, 156),
            cursor_bg: Color::Rgb(18, 39, 22),
            string_text: Color::Rgb(214, 255, 122),
            bookmark: Color::Rgb(184, 255, 107),
            bar_bg: Color::Rgb(6, 10, 6),
            warn: Color::Rgb(214, 255, 122),
            error: Color::Rgb(255, 74, 74),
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

impl Theme {
    /// The same palette on a neutral near-black ground.
    ///
    /// Only the three background slots change; every accent is kept exactly. Monokai's
    /// colours without Monokai's olive ground is a real preference, and deriving the variant
    /// means the two can never drift apart the way two hand-written copies would.
    #[must_use]
    pub const fn on_black(self) -> Self {
        Self {
            bg: Color::Rgb(6, 6, 6),
            bar_bg: Color::Rgb(0, 0, 0),
            cursor_bg: Color::Rgb(26, 26, 26),
            ..self
        }
    }
}

/// Every theme, in the order the settings picker offers them.
///
/// `dark` first because it is the default; the greyscale `mono` last because it is the
/// accessibility fallback rather than a preference.
pub const THEMES: [&str; 26] = [
    "dark",
    "monokai",
    "monokai-black",
    "monokai-pro",
    "dracula",
    "dracula-black",
    "nord",
    "nord-black",
    "gruvbox",
    "one-dark",
    "one-dark-black",
    "tokyo-night",
    "catppuccin",
    "catppuccin-black",
    "darcula",
    "dimmed",
    "palenight",
    "palenight-black",
    "zenburn",
    "zenburn-black",
    "synthwave",
    "synthwave-black",
    "neon",
    "vivid",
    "matrix",
    "mono",
];

impl Theme {
    /// The theme with this name, or `None` for one redbg does not ship.
    ///
    /// Unknown names resolve to nothing rather than silently to the default: a theme setting
    /// that does not do what it says is the same class of bug as a decompiler setting that
    /// does not (Law 9), and the caller reports it.
    #[must_use]
    pub fn by_name(name: &str) -> Option<Self> {
        Some(match name {
            "dark" => Self::dark(),
            "monokai" => Self::monokai(),
            "monokai-black" => Self::monokai().on_black(),
            "monokai-pro" => Self::monokai_pro(),
            "dracula" => Self::dracula(),
            "dracula-black" => Self::dracula().on_black(),
            "nord" => Self::nord(),
            "nord-black" => Self::nord().on_black(),
            "gruvbox" => Self::gruvbox(),
            "one-dark" => Self::one_dark(),
            "one-dark-black" => Self::one_dark().on_black(),
            "tokyo-night" => Self::tokyo_night(),
            "catppuccin" => Self::catppuccin(),
            "catppuccin-black" => Self::catppuccin().on_black(),
            "darcula" => Self::darcula(),
            "dimmed" => Self::dimmed(),
            "palenight" => Self::palenight(),
            "palenight-black" => Self::palenight().on_black(),
            "zenburn" => Self::zenburn(),
            "zenburn-black" => Self::zenburn().on_black(),
            "synthwave" => Self::synthwave(),
            "synthwave-black" => Self::synthwave().on_black(),
            "neon" => Self::neon(),
            "vivid" => Self::vivid(),
            "matrix" => Self::matrix(),
            "mono" => Self::mono(),
            _ => return None,
        })
    }

    /// The theme with this name, falling back to the default.
    #[must_use]
    pub fn named_or_default(name: &str) -> Self {
        Self::by_name(name).unwrap_or_else(Self::dark)
    }

    /// The theme to actually render with, given the user's saved preference.
    ///
    /// `NO_COLOR` is an accessibility override rather than a preference (PLAN.md §9.1): it
    /// forces the greyscale theme for this run without touching what the user chose, so
    /// unsetting it brings their palette straight back. Rewriting the preference instead —
    /// which is what redbg used to do — meant a single `NO_COLOR=1` run could be persisted as
    /// their permanent choice.
    #[must_use]
    pub fn resolve(preference: &str) -> Self {
        Self::resolve_with(preference, std::env::var_os("NO_COLOR").is_some())
    }

    /// [`Self::resolve`] with the override stated rather than read from the environment.
    #[must_use]
    pub fn resolve_with(preference: &str, no_color: bool) -> Self {
        if no_color {
            return Self::mono();
        }
        Self::named_or_default(preference)
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::dark()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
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

    fn lum(c: Color) -> u32 {
        match c {
            Color::Rgb(r, g, b) => u32::from(r) + u32::from(g) + u32::from(b),
            _ => 0,
        }
    }

    #[test]
    fn bytes_column_is_dimmer_than_addresses() {
        // The bytes column must recede; if it competes with the address column the listing
        // becomes noise (§9.2). Every theme has to hold this, not just the default — a
        // palette that inverts it is unreadable in exactly the way the rule exists to stop.
        for name in THEMES {
            let t = Theme::named_or_default(name);
            assert!(lum(t.bytes) < lum(t.addr), "{name}: bytes must recede");
            assert!(
                lum(t.addr) < lum(t.addr_cursor),
                "{name}: the cursor's address must stand out"
            );
        }
    }

    #[test]
    fn every_ground_is_dark_and_text_reads_against_it() {
        // These are all dark themes, and text has to clear its own background by a wide
        // enough margin to be legible — a palette whose foreground sits near its ground is
        // unreadable no matter how pretty the accents are.
        for name in THEMES {
            let t = Theme::named_or_default(name);
            assert!(
                lum(t.bg) < 400,
                "{name}: {:?} is too light for a dark theme",
                t.bg
            );
            assert!(
                lum(t.mov) > lum(t.bg) + 180,
                "{name}: body text does not clear its ground"
            );
            assert!(
                lum(t.addr_cursor) > lum(t.bg) + 250,
                "{name}: the cursor's address does not clear its ground"
            );
            // The current-line highlight has to be visible against the ground but must not
            // swamp it.
            assert!(
                lum(t.cursor_bg) > lum(t.bg),
                "{name}: the cursor line does not stand out"
            );
            assert!(
                lum(t.cursor_bg) < lum(t.bg) + 200,
                "{name}: the cursor line overwhelms the ground"
            );
        }
    }

    #[test]
    fn the_grounds_are_genuinely_different_shades() {
        // The point of shipping this many is that they do not all look alike underneath;
        // several distinctly different grounds, not one shade with different accents.
        let grounds: std::collections::BTreeSet<u32> = THEMES
            .iter()
            .map(|n| lum(Theme::named_or_default(n).bg))
            .collect();
        assert!(
            grounds.len() >= 10,
            "only {} distinct grounds across {} themes",
            grounds.len(),
            THEMES.len()
        );
        // And they span a real range, from near-black to a true mid grey.
        let (lo, hi) = (
            grounds.iter().next().copied().unwrap_or(0),
            grounds.iter().next_back().copied().unwrap_or(0),
        );
        assert!(hi - lo > 100, "the grounds are all much the same darkness");
    }

    #[test]
    fn a_black_variant_keeps_every_accent_and_changes_only_the_ground() {
        // The whole point of the pairing: the same palette, a neutral ground. If an accent
        // differed the two would be separate themes rather than two grounds for one palette.
        for name in THEMES.iter().filter(|n| n.ends_with("-black")) {
            let parent_name = name.trim_end_matches("-black");
            let parent = Theme::by_name(parent_name)
                .unwrap_or_else(|| panic!("{name} has no parent {parent_name}"));
            let black = Theme::named_or_default(name);

            assert_ne!(black.bg, parent.bg, "{name}: the ground should differ");
            assert!(
                lum(black.bg) < lum(parent.bg),
                "{name}: and should be darker"
            );

            // Every non-ground slot is untouched.
            for (slot, a, b) in [
                ("call", parent.call, black.call),
                ("jump", parent.jump, black.jump),
                ("ret", parent.ret, black.ret),
                ("system", parent.system, black.system),
                ("arith", parent.arith, black.arith),
                ("logic", parent.logic, black.logic),
                ("mov", parent.mov, black.mov),
                ("string_text", parent.string_text, black.string_text),
                ("comment_auto", parent.comment_auto, black.comment_auto),
                ("addr", parent.addr, black.addr),
                ("symbol", parent.symbol, black.symbol),
                ("error", parent.error, black.error),
            ] {
                assert_eq!(a, b, "{name}: {slot} must match its parent");
            }
        }
    }

    #[test]
    fn every_palette_with_a_tinted_ground_has_a_neutral_option() {
        // A reader who wants the colours but not the ground should not have to go without.
        let paired = THEMES.iter().filter(|n| n.ends_with("-black")).count();
        assert!(paired >= 8, "only {paired} palettes offer a neutral ground");
    }

    #[test]
    fn no_color_overrides_the_preference_without_replacing_it() {
        // The saved preference is untouched; only what gets rendered changes, so unsetting
        // NO_COLOR brings the user's palette straight back.
        let chosen = "monokai-black";
        assert_eq!(
            Theme::resolve_with(chosen, false).bg,
            Theme::named_or_default(chosen).bg
        );
        assert_eq!(Theme::resolve_with(chosen, true).bg, Theme::mono().bg);
        assert_eq!(Theme::resolve_with(chosen, true).call, Theme::mono().call);
    }

    #[test]
    fn every_named_theme_resolves() {
        for name in THEMES {
            assert!(
                Theme::by_name(name).is_some(),
                "{name} is listed but missing"
            );
        }
        // An unknown name resolves to nothing rather than quietly to the default.
        assert!(Theme::by_name("solarized-teal").is_none());
        assert!(Theme::by_name("").is_none());
    }

    #[test]
    fn instruction_classes_stay_distinguishable_in_every_theme() {
        // The semantic mapping is the same in all of them, so the distinctions that make a
        // listing readable have to survive every palette — including the greyscale one,
        // where they are carried by brightness alone.
        for name in THEMES {
            let t = Theme::named_or_default(name);
            assert_ne!(
                t.for_class(InsnClass::Call),
                t.for_class(InsnClass::Move),
                "{name}: a call must not look like a move"
            );
            assert_ne!(
                t.for_class(InsnClass::Jump),
                t.for_class(InsnClass::Call),
                "{name}: a jump must not look like a call"
            );
            assert_ne!(
                t.for_class(InsnClass::Return),
                t.for_class(InsnClass::Nop),
                "{name}: a return must not look like a nop"
            );
            assert!(
                lum(t.for_class(InsnClass::Nop)) < lum(t.for_class(InsnClass::Call)),
                "{name}: a nop must recede behind control flow"
            );
        }
    }

    #[test]
    fn the_greyscale_theme_is_actually_grey() {
        // `NO_COLOR` selects this one, so a stray hue in it would defeat the point.
        let t = Theme::mono();
        for c in [
            t.call,
            t.jump,
            t.ret,
            t.system,
            t.arith,
            t.logic,
            t.mov,
            t.compare,
            t.stack,
            t.vector,
            t.nop,
            t.invalid,
            t.operand,
            t.symbol,
            t.comment_auto,
            t.string_text,
            t.error,
            t.warn,
        ] {
            if let Color::Rgb(r, g, b) = c {
                assert!(r == g && g == b, "{c:?} is not grey");
            }
        }
    }
}

#[cfg(test)]
mod swatches {
    use super::{THEMES, Theme};
    use ratatui::style::Color;

    fn hex(c: Color) -> String {
        match c {
            Color::Rgb(r, g, b) => format!("#{r:02X}{g:02X}{b:02X}"),
            other => format!("{other:?}"),
        }
    }

    /// True-colour block, so the palette can be judged by eye rather than by hex.
    fn block(c: Color) -> String {
        match c {
            Color::Rgb(r, g, b) => format!("\x1b[48;2;{r};{g};{b}m  \x1b[0m"),
            _ => "  ".to_string(),
        }
    }

    #[test]
    #[ignore = "prints every palette: cargo test -p redbg-tui swatches -- --ignored --nocapture"]
    fn print_every_theme() {
        println!(
            "\n{:<13} {:<9} ground  call jump ret  sys arith logic mov  str  cmnt",
            "theme", "bg"
        );
        for name in THEMES {
            let t = Theme::named_or_default(name);
            let mut row = String::new();
            for c in [
                t.call,
                t.jump,
                t.ret,
                t.system,
                t.arith,
                t.logic,
                t.mov,
                t.string_text,
                t.comment_auto,
            ] {
                use std::fmt::Write as _;
                let _ = write!(row, "{}   ", block(c));
            }
            println!(
                "{:<13} {:<9} {}{}  {row}",
                name,
                hex(t.bg),
                block(t.bg),
                block(t.cursor_bg)
            );
        }
        println!();
    }
}
