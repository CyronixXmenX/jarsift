//! A minimal, read-only Java class file parser.
//!
//! It only extracts what the scanner needs: the constant pool, the class name,
//! and for every method the constant pool entries its bytecode refers to
//! (method calls and string constants). Nothing is ever loaded or executed.

use std::collections::HashSet;

#[derive(Debug, Clone)]
pub enum Const {
    Unused,
    Utf8(String),
    Class(u16),
    Str(u16),
    MemberRef { class: u16, name_type: u16 },
    NameAndType { name: u16 },
    MethodHandle { reference: u16 },
    Other,
}

#[derive(Debug)]
pub struct Method {
    pub name: String,
    pub desc: String,
    /// Constant pool indices used by `invoke*` and `ldc*` instructions.
    pub refs: Vec<u16>,
}

#[derive(Debug)]
pub struct ClassFile {
    pub pool: Vec<Const>,
    pub name: String,
    pub super_name: String,
    pub methods: Vec<Method>,
}

/// A call target resolved from the constant pool: owner, name, descriptor.
pub struct MemberName<'a> {
    pub owner: &'a str,
    pub name: &'a str,
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn u1(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.p).ok_or("unexpected end of class file")?;
        self.p += 1;
        Ok(v)
    }
    fn u2(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes([self.u1()?, self.u1()?]))
    }
    fn u4(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes([self.u1()?, self.u1()?, self.u1()?, self.u1()?]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.p.checked_add(n).ok_or("length overflow")?;
        let s = self.b.get(self.p..end).ok_or("unexpected end of class file")?;
        self.p = end;
        Ok(s)
    }
}

pub fn is_class(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
}

impl ClassFile {
    pub fn parse(bytes: &[u8]) -> Result<ClassFile, String> {
        let mut r = Reader { b: bytes, p: 0 };
        if r.u4()? != 0xCAFEBABE {
            return Err("not a class file".into());
        }
        r.u2()?; // minor
        r.u2()?; // major
        let count = r.u2()? as usize;
        let mut pool = vec![Const::Unused; count.max(1)];
        let mut i = 1;
        while i < count {
            let tag = r.u1()?;
            pool[i] = match tag {
                1 => {
                    let len = r.u2()? as usize;
                    Const::Utf8(String::from_utf8_lossy(r.take(len)?).into_owned())
                }
                3 | 4 => { r.take(4)?; Const::Other }
                5 | 6 => {
                    r.take(8)?;
                    i += 1; // longs and doubles use two slots
                    Const::Other
                }
                7 => Const::Class(r.u2()?),
                8 => Const::Str(r.u2()?),
                9..=11 => Const::MemberRef { class: r.u2()?, name_type: r.u2()? },
                12 => { let name = r.u2()?; r.u2()?; Const::NameAndType { name } }
                15 => { r.u1()?; Const::MethodHandle { reference: r.u2()? } }
                16 | 19 | 20 => { r.u2()?; Const::Other }
                17 | 18 => { r.take(4)?; Const::Other }
                t => return Err(format!("unknown constant pool tag {t} at index {i}")),
            };
            i += 1;
        }

        r.u2()?; // access flags
        let this = r.u2()?;
        let sup = r.u2()?;
        let n_if = r.u2()? as usize;
        r.take(n_if * 2)?;

        let mut cf = ClassFile { pool, name: String::new(), super_name: String::new(), methods: Vec::new() };
        cf.name = cf.class_name(this).unwrap_or("<unknown>").to_string();
        cf.super_name = cf.class_name(sup).unwrap_or("").to_string();

        // Fields: skipped, but their attributes have to be walked over.
        for _ in 0..r.u2()? {
            r.take(6)?;
            skip_attributes(&mut r)?;
        }

        for _ in 0..r.u2()? {
            r.u2()?; // access
            let name = cf.utf8(r.u2()?).unwrap_or("?").to_string();
            let desc = cf.utf8(r.u2()?).unwrap_or("?").to_string();
            let mut refs = Vec::new();
            for _ in 0..r.u2()? {
                let attr_name = r.u2()?;
                let len = r.u4()? as usize;
                let body = r.take(len)?;
                if cf.utf8(attr_name) == Some("Code") {
                    refs = code_refs(body)?;
                }
            }
            cf.methods.push(Method { name, desc, refs });
        }
        Ok(cf)
    }

    pub fn utf8(&self, i: u16) -> Option<&str> {
        match self.pool.get(i as usize)? {
            Const::Utf8(s) => Some(s),
            _ => None,
        }
    }

    pub fn class_name(&self, i: u16) -> Option<&str> {
        match self.pool.get(i as usize)? {
            Const::Class(n) => self.utf8(*n),
            _ => None,
        }
    }

    /// The text of a `String` constant.
    pub fn string(&self, i: u16) -> Option<&str> {
        match self.pool.get(i as usize)? {
            Const::Str(n) => self.utf8(*n),
            _ => None,
        }
    }

    /// Resolves a field/method reference (or a method handle pointing at one).
    pub fn member(&self, i: u16) -> Option<MemberName<'_>> {
        match self.pool.get(i as usize)? {
            Const::MemberRef { class, name_type } => {
                let owner = self.class_name(*class)?;
                match self.pool.get(*name_type as usize)? {
                    Const::NameAndType { name } => {
                        Some(MemberName { owner, name: self.utf8(*name)? })
                    }
                    _ => None,
                }
            }
            Const::MethodHandle { reference } => self.member(*reference),
            _ => None,
        }
    }

    /// Every constant pool index used by some method's bytecode.
    pub fn used_indices(&self) -> HashSet<u16> {
        self.methods.iter().flat_map(|m| m.refs.iter().copied()).collect()
    }
}

fn skip_attributes(r: &mut Reader) -> Result<(), String> {
    for _ in 0..r.u2()? {
        r.u2()?;
        let len = r.u4()? as usize;
        r.take(len)?;
    }
    Ok(())
}

/// Walks a Code attribute's bytecode and returns the constant pool indices of
/// every `ldc`, `ldc_w` and `invoke*` instruction.
fn code_refs(attr: &[u8]) -> Result<Vec<u16>, String> {
    let mut r = Reader { b: attr, p: 0 };
    r.u2()?; // max_stack
    r.u2()?; // max_locals
    let len = r.u4()? as usize;
    let code = r.take(len)?;
    let mut refs = Vec::new();
    let mut pc = 0usize;
    let u2 = |at: usize| -> Option<u16> {
        Some(u16::from_be_bytes([*code.get(at)?, *code.get(at + 1)?]))
    };
    let i4 = |at: usize| -> Option<i32> {
        Some(i32::from_be_bytes([*code.get(at)?, *code.get(at + 1)?, *code.get(at + 2)?, *code.get(at + 3)?]))
    };
    while pc < code.len() {
        let op = code[pc];
        let size = match op {
            0x12 => {
                refs.push(*code.get(pc + 1).ok_or("truncated ldc")? as u16);
                2
            }
            0x13 | 0xb6 | 0xb7 | 0xb8 => {
                refs.push(u2(pc + 1).ok_or("truncated instruction")?);
                3
            }
            0xb9 | 0xba => {
                refs.push(u2(pc + 1).ok_or("truncated instruction")?);
                5
            }
            0x00..=0x0f | 0x1a..=0x35 | 0x3b..=0x83 | 0x85..=0x98 | 0xac..=0xb1 | 0xbe | 0xbf | 0xc2 | 0xc3 => 1,
            0x10 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
            0x11 | 0x14 | 0x84 | 0x99..=0xa8 | 0xb2..=0xb5 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => 3,
            0xc5 => 4,
            0xc8 | 0xc9 => 5,
            0xc4 => if code.get(pc + 1) == Some(&0x84) { 6 } else { 4 },
            0xaa | 0xab => {
                let base = pc + 1 + (4 - (pc + 1) % 4) % 4;
                if op == 0xaa {
                    let low = i4(base + 4).ok_or("truncated tableswitch")? as i64;
                    let high = i4(base + 8).ok_or("truncated tableswitch")? as i64;
                    let n = (high - low + 1).max(0) as usize;
                    base + 12 + n * 4 - pc
                } else {
                    let n = i4(base + 4).ok_or("truncated lookupswitch")?.max(0) as usize;
                    base + 8 + n * 8 - pc
                }
            }
            _ => return Err(format!("invalid opcode 0x{op:02x} at {pc}")),
        };
        pc += size;
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Corrupted class files must give an error, never a panic or a hang.
    #[test]
    fn corrupted_input_never_panics() {
        let base = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/samples/out/clean.jar")).unwrap();
        // Use the zip bytes themselves as a source of odd data after the magic.
        let mut seed: u64 = 0x9E3779B97F4A7C15;
        for len in [0usize, 4, 8, 10, 50, 300, 1000] {
            for _ in 0..300 {
                let mut buf = vec![0xCA, 0xFE, 0xBA, 0xBE];
                for _ in 0..len {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    buf.push(base[(seed as usize) % base.len()] ^ (seed >> 32) as u8);
                }
                let _ = ClassFile::parse(&buf);
            }
        }
    }
}
