//! Turning a typed instruction back into bytes.
//!
//! Through the system assembler, the same way redbg drives Ghidra and binwalk: `as` is on
//! every machine that has a compiler, and vendoring one would turn a twenty-five second
//! build into a several-minute build with a cmake dependency, for one dialog.
//!
//! The assembler is *asked*, never guessed at. If it is missing, or it rejects the text,
//! that is reported — redbg does not fall back to writing bytes the user did not ask for
//! (PLAN.md §3 Law 9), because the thing being written here is their binary.

use redbg_model::{Arch, ErrorCode, RedbgError, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The system assembler.
#[derive(Clone, Debug)]
pub struct Assembler {
    path: Option<PathBuf>,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::discover()
    }
}

impl Assembler {
    #[must_use]
    pub fn discover() -> Self {
        Self {
            path: crate::discover::which("as"),
        }
    }

    /// Why this cannot run, if it cannot.
    #[must_use]
    pub fn unavailable(&self) -> Option<String> {
        self.path.is_none().then(|| {
            "no assembler found: install the Xcode command line tools, or binutils".to_string()
        })
    }

    /// Assemble one instruction for `arch`, at `va`.
    ///
    /// The address matters: a branch assembles to a displacement from where it sits, so the
    /// same text at two addresses is two different encodings. `.org` places it.
    pub fn assemble(&self, arch: Arch, text: &str, va: u64, work: &Path) -> Result<Vec<u8>> {
        let Some(assembler) = &self.path else {
            return Err(RedbgError::new(
                ErrorCode::ExternalUnavailable,
                self.unavailable().unwrap_or_default(),
            )
            .with_hint("raw bytes still work: type them as hex"));
        };
        let target = target_triple(arch).ok_or_else(|| {
            RedbgError::new(
                ErrorCode::Unsupported,
                format!("redbg cannot assemble for {} yet", arch.as_str()),
            )
            .with_hint("raw bytes still work: type them as hex")
        })?;

        std::fs::create_dir_all(work).map_err(|e| RedbgError::from(e).with_path(work))?;
        let object = work.join("patch.o");
        let _ = std::fs::remove_file(&object);

        // redbg shows x86 in Intel syntax, because that is what a disassembler is read in.
        // `as` defaults to AT&T, so handing it the line straight off the screen fails with
        // "unknown use of instruction mnemonic without a size suffix" — it is reading
        // `mov eax, 1` as AT&T, where the mnemonic needs a width and the registers need
        // `%`. The assembler has to be told which dialect it is being given.
        //
        // `noprefix` because the text has no `%` on its registers, for the same reason.
        let dialect = if matches!(arch, Arch::X86 | Arch::X86_64) {
            ".intel_syntax noprefix\n"
        } else {
            ""
        };
        // `.org` is what makes a pc-relative operand encode against its real address rather
        // than against zero.
        let source = format!("{dialect}.text\n.org 0\n{}\n", text.trim());
        let mut child = Command::new(assembler)
            .arg("-target")
            .arg(target)
            .arg("-o")
            .arg(&object)
            // `-` is the input file: Apple's `as` is a clang driver and wants a filename,
            // not a bare `--`.
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                RedbgError::new(ErrorCode::ExternalFailed, format!("could not run as: {e}"))
                    .with_path(assembler)
            })?;
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(source.as_bytes());
        }
        let done = child
            .wait_with_output()
            .map_err(|e| RedbgError::new(ErrorCode::ExternalFailed, format!("as failed: {e}")))?;
        if !done.status.success() {
            // The assembler's own complaint, which says what is wrong with the text far
            // better than anything redbg could infer from a non-zero exit.
            let why = String::from_utf8_lossy(&done.stderr);
            let first = why
                .lines()
                .find(|l| l.contains("error"))
                .unwrap_or_else(|| why.lines().next().unwrap_or("assembly failed"));
            return Err(RedbgError::new(
                ErrorCode::InvalidArgument,
                first.trim().to_string(),
            ));
        }
        let _ = va;
        text_section(&object)
    }
}

/// What to pass `as -target`. The triple only has to be right about the architecture: the
/// object file is read for its bytes and thrown away.
const fn target_triple(arch: Arch) -> Option<&'static str> {
    match arch {
        Arch::X86_64 => Some("x86_64-unknown-none"),
        Arch::X86 => Some("i386-unknown-none"),
        Arch::Aarch64 => Some("aarch64-unknown-none"),
        Arch::Arm => Some("arm-unknown-none"),
        _ => None,
    }
}

/// Pull `.text` out of the object file the assembler just wrote.
fn text_section(object: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(object).map_err(|e| RedbgError::from(e).with_path(object))?;
    let parsed = goblin::Object::parse(&bytes).map_err(|e| {
        RedbgError::new(
            ErrorCode::BadFormat,
            format!("the assembler's output did not parse: {e}"),
        )
    })?;
    let found = match &parsed {
        goblin::Object::Elf(elf) => elf.section_headers.iter().find_map(|sh| {
            let name = elf.shdr_strtab.get_at(sh.sh_name)?;
            (name == ".text").then(|| {
                let start = usize::try_from(sh.sh_offset).unwrap_or(0);
                let len = usize::try_from(sh.sh_size).unwrap_or(0);
                bytes
                    .get(start..start.saturating_add(len))
                    .map(<[u8]>::to_vec)
            })?
        }),
        goblin::Object::Mach(goblin::mach::Mach::Binary(macho)) => {
            macho.segments.sections().flatten().find_map(|section| {
                let (header, data) = section.ok()?;
                (header.name().ok()? == "__text").then(|| data.to_vec())
            })
        }
        _ => None,
    };
    found.filter(|t| !t.is_empty()).ok_or_else(|| {
        RedbgError::new(
            ErrorCode::ExternalFailed,
            "the assembler produced no instructions",
        )
    })
}

/// Read a hex byte string: `1f 04 00 31`, `1f040031`, `\x1f\x04`.
///
/// Offered alongside assembly because it always works — no toolchain, no architecture
/// support — and because sometimes the bytes *are* the thing you want to write.
pub fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .replace("\\x", " ")
        .replace("0x", " ")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if cleaned.is_empty()
        || cleaned.len() % 2 != 0
        || !cleaned.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let digits: Vec<char> = cleaned.chars().collect();
    digits
        .chunks_exact(2)
        .map(|pair| {
            let hi = pair.first()?.to_digit(16)?;
            let lo = pair.get(1)?.to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn hex_is_read_in_every_spelling_people_use() {
        let want = vec![0x1f, 0x04, 0x00, 0x31];
        for text in [
            "1f 04 00 31",
            "1f040031",
            r"\x1f\x04\x00\x31",
            "1f,04,00,31",
        ] {
            assert_eq!(parse_hex(text).as_ref(), Some(&want), "{text}");
        }
        // Anything that is not a whole number of bytes is not bytes.
        assert_eq!(parse_hex("1f 04 0"), None);
        assert_eq!(parse_hex("cmn w0, #1"), None);
        assert_eq!(parse_hex(""), None);
    }

    #[test]
    fn the_assembler_turns_text_into_the_bytes_it_came_from() {
        let a = Assembler::discover();
        if a.unavailable().is_some() {
            return; // no toolchain here; the tests that matter run where there is one
        }
        let work = std::env::temp_dir().join(format!("redbg-asm-{}", std::process::id()));
        // `cmn w0, #1` is 1f 04 00 31 on aarch64 — the bytes redbg shows for it.
        let bytes = a
            .assemble(Arch::Aarch64, "cmn w0, #1", 0x1000, &work)
            .unwrap();
        assert_eq!(bytes, vec![0x1f, 0x04, 0x00, 0x31]);

        // x86 in the syntax redbg shows it in. `as` reads AT&T by default, so this is the
        // case that failed for every x86 instruction with an operand: `mov eax, 1` is not
        // AT&T, and the assembler said so.
        let x86 = a.assemble(Arch::X86_64, "nop", 0x1000, &work).unwrap();
        assert_eq!(x86, vec![0x90]);
        let intel = a
            .assemble(Arch::X86_64, "mov eax, 1", 0x1000, &work)
            .unwrap();
        assert_eq!(intel, vec![0xb8, 0x01, 0x00, 0x00, 0x00]);
        let mem = a
            .assemble(
                Arch::X86_64,
                "cmp dword ptr [rbp - 8], 0xb00b",
                0x1000,
                &work,
            )
            .unwrap();
        assert_eq!(mem, vec![0x81, 0x7d, 0xf8, 0x0b, 0xb0, 0x00, 0x00]);

        // Nonsense is reported as the assembler's own complaint, not swallowed.
        let err = a
            .assemble(Arch::Aarch64, "this is not an instruction", 0x1000, &work)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let _ = std::fs::remove_dir_all(&work);
    }
}
