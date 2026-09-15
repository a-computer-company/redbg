//! User-defined types: the structures a reverse engineer reconstructs as they work.
//!
//! A decompiler shows `*(_QWORD *)(a1 + 96)`; understanding the program means learning that
//! `a1` is a `Task *` and `+96` is its `priority` field, and never having to decode that
//! offset again. This module is the vocabulary for saying so — primitives, pointers, arrays,
//! and named structs — and the layout arithmetic that turns a struct definition into the
//! concrete field-at-offset map that gets overlaid on memory.
//!
//! Layout follows the C rule a compiler would have used: each field sits at the next offset
//! aligned to its own alignment, and the struct's size is padded up to its widest member.
//! That is what makes an overlaid struct line up with the bytes the compiler actually wrote.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A type, by value. Named types refer into a [`TypeStore`] by name so a struct can mention
/// another (or, through a pointer, itself) without the definitions having to be inlined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    Void,
    Bool,
    /// A `bytes`-wide integer; `signed` distinguishes `i32` from `u32`.
    Int {
        signed: bool,
        bytes: u8,
    },
    Float {
        bytes: u8,
    },
    Pointer(Box<Type>),
    Array {
        element: Box<Type>,
        count: u64,
    },
    /// A struct or alias defined in the store.
    Named(String),
}

impl Type {
    /// The number of bytes this type occupies, resolving named types through the store.
    ///
    /// `None` for `void` and for a named type the store does not know — a size that cannot be
    /// computed must not be guessed, because a wrong size silently mis-lays every field after
    /// it.
    #[must_use]
    pub fn size(&self, store: &TypeStore) -> Option<u64> {
        match self {
            Self::Void => None,
            Self::Bool => Some(1),
            Self::Int { bytes, .. } | Self::Float { bytes } => Some(u64::from(*bytes)),
            // A pointer is the target's width, not the pointee's. 64-bit is the only target
            // redbg lays structs for today; a 32-bit mode would thread the width through here.
            Self::Pointer(_) => Some(8),
            Self::Array { element, count } => element.size(store)?.checked_mul(*count),
            Self::Named(name) => store.get(name)?.size(store),
        }
    }

    /// The alignment this type requires. Equal to its size for primitives, the element's for
    /// arrays, and the widest member's for structs.
    #[must_use]
    pub fn align(&self, store: &TypeStore) -> u64 {
        match self {
            Self::Void | Self::Bool => 1,
            Self::Int { bytes, .. } | Self::Float { bytes } => u64::from(*bytes).max(1),
            Self::Pointer(_) => 8,
            Self::Array { element, .. } => element.align(store),
            Self::Named(name) => store.get(name).map_or(1, |d| d.align(store)),
        }
    }

    /// A short, stable rendering: `u32`, `char *`, `Task *`, `u8[16]`.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Void => "void".into(),
            Self::Bool => "bool".into(),
            Self::Int { signed, bytes } => {
                format!(
                    "{}{}",
                    if *signed { 'i' } else { 'u' },
                    u32::from(*bytes) * 8
                )
            }
            Self::Float { bytes } => format!("f{}", u32::from(*bytes) * 8),
            Self::Pointer(inner) => format!("{} *", inner.render()),
            Self::Array { element, count } => format!("{}[{count}]", element.render()),
            Self::Named(name) => name.clone(),
        }
    }
}

/// One field of a struct, with the offset layout assigned it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub offset: u64,
}

/// A named struct: fields with computed offsets, and the total (padded) size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<Field>,
    pub size: u64,
    pub align: u64,
}

/// A function prototype — a name, a return type, and named parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prototype {
    pub name: String,
    pub ret: Type,
    pub params: Vec<(String, Type)>,
}

impl Prototype {
    /// The one-line C-ish signature: `int parse(char *input, u32 len)`.
    #[must_use]
    pub fn render(&self) -> String {
        let params = self
            .params
            .iter()
            .map(|(n, t)| format!("{} {n}", t.render()))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{} {}({params})", self.ret.render(), self.name)
    }
}

/// A named definition in the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeDef {
    Struct(StructDef),
    /// A typedef: another name for a type.
    Alias {
        name: String,
        ty: Type,
    },
    Prototype(Prototype),
}

impl TypeDef {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Struct(s) => &s.name,
            Self::Alias { name, .. } => name,
            Self::Prototype(p) => &p.name,
        }
    }

    #[must_use]
    pub fn size(&self, store: &TypeStore) -> Option<u64> {
        match self {
            Self::Struct(s) => Some(s.size),
            Self::Alias { ty, .. } => ty.size(store),
            // A prototype is not a value with a size; it describes a function.
            Self::Prototype(_) => None,
        }
    }

    #[must_use]
    pub fn align(&self, store: &TypeStore) -> u64 {
        match self {
            Self::Struct(s) => s.align,
            Self::Alias { ty, .. } => ty.align(store),
            Self::Prototype(_) => 1,
        }
    }
}

/// The set of types the user has defined for a binary.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TypeStore {
    defs: BTreeMap<String, TypeDef>,
}

impl TypeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, def: TypeDef) {
        self.defs.insert(def.name().to_string(), def);
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TypeDef> {
        self.defs.get(name)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.defs.remove(name).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TypeDef> {
        self.defs.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.defs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.defs.is_empty()
    }

    /// Lay a struct out over `base`, giving each field its absolute address.
    ///
    /// This is the overlay a struct type "propagates" onto memory: once the shape is known,
    /// every offset the code touches has a name and a type. Arrays and nested structs are
    /// reported at their head; a caller that wants to descend re-lays the field's type at its
    /// address.
    #[must_use]
    pub fn layout(&self, name: &str, base: u64) -> Option<Vec<FieldInstance>> {
        let TypeDef::Struct(def) = self.get(name)? else {
            return None;
        };
        Some(
            def.fields
                .iter()
                .map(|f| FieldInstance {
                    name: f.name.clone(),
                    ty: f.ty.render(),
                    va: base.wrapping_add(f.offset),
                    offset: f.offset,
                    size: f.ty.size(self).unwrap_or(0),
                })
                .collect(),
        )
    }
}

/// One field of a struct laid at a concrete address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldInstance {
    pub name: String,
    pub ty: String,
    pub va: u64,
    pub offset: u64,
    pub size: u64,
}

/// Build a [`StructDef`] from fields given only their types, assigning C-rule offsets.
///
/// The caller supplies `(name, type)` in declaration order; this places each at the next
/// suitably aligned offset and pads the whole to the widest member, exactly as a C compiler
/// would, so the result overlays real memory correctly.
#[must_use]
pub fn lay_out_struct(name: &str, fields: Vec<(String, Type)>, store: &TypeStore) -> StructDef {
    let mut offset = 0u64;
    let mut max_align = 1u64;
    let mut laid = Vec::with_capacity(fields.len());
    for (fname, ty) in fields {
        let align = ty.align(store).max(1);
        max_align = max_align.max(align);
        offset = round_up(offset, align);
        let size = ty.size(store).unwrap_or(0);
        laid.push(Field {
            name: fname,
            ty,
            offset,
        });
        offset = offset.saturating_add(size);
    }
    let size = round_up(offset, max_align);
    StructDef {
        name: name.to_string(),
        fields: laid,
        size,
        align: max_align,
    }
}

fn round_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    value.div_ceil(align).saturating_mul(align)
}

/// Parse one type expression: a base name, then any number of `*`, then an optional `[N]`.
///
/// Bases are the fixed-width spellings (`u32`, `i8`, `f64`, `bool`, `void`), the C-friendly
/// aliases `char` (`i8`) and `ptr` (`void *`), or a name defined in the store. Kept small and
/// unambiguous on purpose: this is a note-taking vocabulary, not a C compiler front-end.
#[must_use]
pub fn parse_type(text: &str) -> Option<Type> {
    let text = text.trim();
    // An `[N]` suffix wraps the rest in an array.
    if let Some(open) = text.rfind('[') {
        let close = text.find(']')?;
        if close > open {
            let count: u64 = text.get(open + 1..close)?.trim().parse().ok()?;
            let element = parse_type(text.get(..open)?)?;
            return Some(Type::Array {
                element: Box::new(element),
                count,
            });
        }
    }
    // Trailing `*` (any number) makes a pointer.
    if let Some(stripped) = text.strip_suffix('*') {
        return Some(Type::Pointer(Box::new(parse_type(stripped)?)));
    }

    let base = text.trim();
    Some(match base {
        "void" => Type::Void,
        "bool" => Type::Bool,
        "char" => Type::Int {
            signed: true,
            bytes: 1,
        },
        "ptr" => Type::Pointer(Box::new(Type::Void)),
        "f32" => Type::Float { bytes: 4 },
        "f64" => Type::Float { bytes: 8 },
        _ => {
            if let Some(bits) = base.strip_prefix('u').or_else(|| base.strip_prefix('i'))
                && let Ok(width) = bits.parse::<u16>()
                && width % 8 == 0
                && (8..=64).contains(&width)
            {
                return Some(Type::Int {
                    signed: base.starts_with('i'),
                    bytes: u8::try_from(width / 8).unwrap_or(0),
                });
            }
            if base.is_empty() || !base.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return None;
            }
            Type::Named(base.to_string())
        }
    })
}

/// Parse a definition: a struct, a typedef, or a prototype.
///
/// - `struct Name { u32 a; ptr b; Foo c; }`
/// - `typedef Name = u8*;`
/// - `fn name(char *input, u32 len) -> i32;`
///
/// The store is needed to size fields whose type is another named struct, so those must be
/// defined first — the same order a C header would require.
///
/// # Errors
/// Returns a message naming what could not be parsed.
pub fn parse_def(text: &str, store: &TypeStore) -> Result<TypeDef, String> {
    let text = text.trim().trim_end_matches(';').trim();
    if let Some(rest) = text.strip_prefix("struct ") {
        return parse_struct(rest, store);
    }
    if let Some(rest) = text.strip_prefix("typedef ") {
        let (name, ty) = rest.split_once('=').ok_or("typedef needs `Name = type`")?;
        let ty = parse_type(ty).ok_or_else(|| format!("unknown type: {}", ty.trim()))?;
        return Ok(TypeDef::Alias {
            name: name.trim().to_string(),
            ty,
        });
    }
    if let Some(rest) = text.strip_prefix("fn ") {
        return parse_prototype(rest);
    }
    Err("expected `struct`, `typedef`, or `fn`".to_string())
}

fn parse_struct(rest: &str, store: &TypeStore) -> Result<TypeDef, String> {
    let open = rest.find('{').ok_or("struct needs a `{ … }` body")?;
    let close = rest.rfind('}').ok_or("struct body is not closed")?;
    let name = rest.get(..open).unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err("struct needs a name".to_string());
    }
    let body = rest.get(open + 1..close).unwrap_or_default();
    let mut fields = Vec::new();
    for decl in body.split(';').map(str::trim).filter(|d| !d.is_empty()) {
        let (ty, field) =
            split_declaration(decl).ok_or_else(|| format!("field `{decl}` needs `type name`"))?;
        fields.push((field, ty));
    }
    Ok(TypeDef::Struct(lay_out_struct(&name, fields, store)))
}

fn parse_prototype(rest: &str) -> Result<TypeDef, String> {
    let open = rest.find('(').ok_or("prototype needs `(…)`")?;
    let close = rest
        .find(')')
        .ok_or("prototype parameter list is not closed")?;
    let name = rest.get(..open).unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err("prototype needs a name".to_string());
    }
    let return_type = rest
        .get(close + 1..)
        .and_then(|r| r.trim().strip_prefix("->"))
        .and_then(parse_type)
        .unwrap_or(Type::Void);
    let mut params = Vec::new();
    let param_text = rest.get(open + 1..close).unwrap_or_default();
    for (i, p) in param_text
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .enumerate()
    {
        let (ty, pname) = match split_declaration(p) {
            Some(pair) => pair,
            // A bare type with no parameter name is allowed; invent one.
            None => (
                parse_type(p).ok_or_else(|| format!("unknown type in parameter `{p}`"))?,
                format!("arg{i}"),
            ),
        };
        params.push((pname, ty));
    }
    Ok(TypeDef::Prototype(Prototype {
        name,
        ret: return_type,
        params,
    }))
}

/// Split a C-style declaration into its type and the declared name.
///
/// The name is the trailing identifier; the `*` of a pointer and the `[N]` of an array bind
/// to the name in C source but to the type in redbg's model, so they are moved across —
/// `Node *next` becomes (`Node *`, `next`) and `u32 items[4]` becomes (`u32[4]`, `items`).
fn split_declaration(decl: &str) -> Option<(Type, String)> {
    let decl = decl.trim();
    // Peel a trailing `[N]` array suffix off the name and remember it for the type.
    let (head, array_suffix) = match (decl.rfind('['), decl.ends_with(']')) {
        (Some(open), true) => (decl.get(..open)?.trim_end(), decl.get(open..)?),
        _ => (decl, ""),
    };
    // The name is the trailing run of identifier characters.
    let name_start = head
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = head.get(name_start..)?.trim();
    if name.is_empty() {
        return None;
    }
    let type_text = format!(
        "{}{array_suffix}",
        head.get(..name_start).unwrap_or_default().trim()
    );
    let ty = parse_type(&type_text)?;
    Some((ty, name.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;

    fn int(signed: bool, bytes: u8) -> Type {
        Type::Int { signed, bytes }
    }

    #[test]
    fn c_alignment_places_and_pads_fields() {
        // struct { u8 a; u32 b; u8 c; } → a@0, b@4 (aligned), c@8, size 12 (padded to 4).
        let store = TypeStore::new();
        let def = lay_out_struct(
            "S",
            vec![
                ("a".into(), int(false, 1)),
                ("b".into(), int(false, 4)),
                ("c".into(), int(false, 1)),
            ],
            &store,
        );
        assert_eq!(def.fields[0].offset, 0);
        assert_eq!(def.fields[1].offset, 4);
        assert_eq!(def.fields[2].offset, 8);
        assert_eq!(def.size, 12);
        assert_eq!(def.align, 4);
    }

    #[test]
    fn pointers_are_eight_wide_and_eight_aligned() {
        let store = TypeStore::new();
        let def = lay_out_struct(
            "S",
            vec![
                ("flag".into(), int(false, 1)),
                (
                    "next".into(),
                    Type::Pointer(Box::new(Type::Named("S".into()))),
                ),
            ],
            &store,
        );
        assert_eq!(
            def.fields[1].offset, 8,
            "pointer aligned to 8 after a 1-byte field"
        );
        assert_eq!(def.size, 16);
    }

    #[test]
    fn a_struct_overlays_onto_an_address() {
        let mut store = TypeStore::new();
        let def = lay_out_struct(
            "Task",
            vec![
                ("id".into(), int(false, 4)),
                ("priority".into(), int(true, 4)),
                ("name".into(), Type::Pointer(Box::new(int(true, 1)))),
            ],
            &store,
        );
        store.insert(TypeDef::Struct(def));
        let fields = store.layout("Task", 0x1000).unwrap();
        assert_eq!(fields[0].va, 0x1000);
        assert_eq!(fields[1].va, 0x1004);
        assert_eq!(fields[2].va, 0x1008);
        assert_eq!(fields[2].ty, "i8 *");
    }

    #[test]
    fn named_types_resolve_their_size_through_the_store() {
        let mut store = TypeStore::new();
        store.insert(TypeDef::Struct(lay_out_struct(
            "Inner",
            vec![("x".into(), int(false, 8)), ("y".into(), int(false, 8))],
            &store,
        )));
        // An outer struct embedding Inner sees it as 16 bytes.
        let outer = lay_out_struct(
            "Outer",
            vec![
                ("tag".into(), int(false, 4)),
                ("inner".into(), Type::Named("Inner".into())),
            ],
            &store,
        );
        // Inner is 8-aligned, so it starts at offset 8, not 4.
        assert_eq!(outer.fields[1].offset, 8);
        assert_eq!(outer.size, 24);
    }

    #[test]
    fn arrays_multiply_the_element_size() {
        let store = TypeStore::new();
        let ty = Type::Array {
            element: Box::new(int(false, 4)),
            count: 8,
        };
        assert_eq!(ty.size(&store), Some(32));
        assert_eq!(ty.render(), "u32[8]");
    }

    #[test]
    fn the_parser_reads_a_struct_with_c_layout() {
        let store = TypeStore::new();
        let def = parse_def("struct Node { u8 tag; Node *next; u32 value; }", &store).unwrap();
        let TypeDef::Struct(s) = def else {
            panic!("expected struct")
        };
        assert_eq!(s.name, "Node");
        assert_eq!(s.fields[0].offset, 0);
        assert_eq!(s.fields[1].offset, 8, "pointer aligns to 8");
        assert_eq!(
            s.fields[1].ty,
            Type::Pointer(Box::new(Type::Named("Node".into())))
        );
        assert_eq!(s.fields[2].offset, 16);
    }

    #[test]
    fn the_parser_reads_typedefs_and_prototypes() {
        let store = TypeStore::new();
        match parse_def("typedef Handle = u64;", &store).unwrap() {
            TypeDef::Alias { name, ty } => {
                assert_eq!(name, "Handle");
                assert_eq!(ty, int(false, 8));
            }
            _ => panic!("expected alias"),
        }
        match parse_def("fn validate(char *key, char *name) -> bool;", &store).unwrap() {
            TypeDef::Prototype(p) => {
                assert_eq!(p.name, "validate");
                assert_eq!(p.ret, Type::Bool);
                assert_eq!(p.params.len(), 2);
                assert_eq!(p.params[0].0, "key");
            }
            _ => panic!("expected prototype"),
        }
    }

    #[test]
    fn parse_type_handles_primitives_pointers_and_arrays() {
        assert_eq!(parse_type("u32"), Some(int(false, 4)));
        assert_eq!(parse_type("i8"), Some(int(true, 1)));
        assert_eq!(parse_type("char"), Some(int(true, 1)));
        assert_eq!(parse_type("f64"), Some(Type::Float { bytes: 8 }));
        assert_eq!(
            parse_type("void *"),
            Some(Type::Pointer(Box::new(Type::Void)))
        );
        assert_eq!(
            parse_type("u8[16]"),
            Some(Type::Array {
                element: Box::new(int(false, 8 / 8)),
                count: 16
            })
        );
        assert_eq!(
            parse_type("u9"),
            Some(Type::Named("u9".into())),
            "u9 is not a width"
        );
        assert!(parse_def("weird Foo", &TypeStore::new()).is_err());
    }

    #[test]
    fn prototypes_render_as_signatures() {
        let proto = Prototype {
            name: "parse".into(),
            ret: int(true, 4),
            params: vec![
                ("input".into(), Type::Pointer(Box::new(int(true, 1)))),
                ("len".into(), int(false, 4)),
            ],
        };
        assert_eq!(proto.render(), "i32 parse(i8 * input, u32 len)");
    }
}
