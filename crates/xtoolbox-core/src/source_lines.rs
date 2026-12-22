//! Finds the source file and line of a code address in the DWARF sections of a `.dSYM`.

use std::collections::BTreeMap;

use addr2line::Context;
use addr2line::gimli::{Dwarf, EndianSlice, Error, LittleEndian, SectionId};
use serde::{Deserialize, Serialize};

/// Deeper chains of inlined calls are cut off.
const INLINE_DEPTH_MAX: usize = 64;

/// A Mach-O section name has at most this many bytes, so `__debug_str_offsets` is cut short.
const MACHO_NAME_BYTES: usize = 16;

/// One function at a code address, with the source position inside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFrame {
    /// Function name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Path of the source file on the machine that compiled it.
    pub file: String,
    /// Line in `file`, counted from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Column in `line`, counted from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

/// Contents of the `__DWARF` sections of one Mach-O slice, by section name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DwarfSections(BTreeMap<String, Vec<u8>>);

impl DwarfSections {
    pub(crate) fn insert(&mut self, name: String, bytes: Vec<u8>) {
        self.0.insert(name, bytes);
    }

    pub(crate) fn has_lines(&self) -> bool {
        ["__debug_info", "__debug_line"]
            .iter()
            .all(|name| self.0.contains_key(*name))
    }

    fn section(&self, id: SectionId) -> &[u8] {
        let mut name = format!("__{}", id.name().trim_start_matches('.'));
        name.truncate(MACHO_NAME_BYTES);
        self.0.get(&name).map_or(&[], Vec::as_slice)
    }
}

/// Looks up the source lines of one Mach-O slice.
pub(crate) struct SourceLines<'a>(Context<EndianSlice<'a, LittleEndian>>);

impl<'a> SourceLines<'a> {
    pub(crate) fn new(sections: &'a DwarfSections) -> Result<Self, Error> {
        let dwarf =
            Dwarf::load(|id| Ok::<_, Error>(EndianSlice::new(sections.section(id), LittleEndian)))?;
        Context::from_dwarf(dwarf).map(Self)
    }

    /// Functions at `address`: the innermost inlined one first, the one that contains it last.
    pub(crate) fn find(&self, address: u64) -> Result<Vec<SourceFrame>, Error> {
        let mut found = Vec::new();
        let mut frames = self.0.find_frames(address).skip_all_loads()?;
        for _ in 0..INLINE_DEPTH_MAX {
            let Some(frame) = frames.next()? else { break };
            let Some(location) = frame.location else {
                continue;
            };
            let Some(file) = location.file else { continue };
            let function = match &frame.function {
                Some(name) => Some(name.raw_name()?.into_owned()),
                None => None,
            };
            found.push(SourceFrame {
                function,
                file: file.to_owned(),
                line: location.line,
                // The compiler writes 0 when it does not know the column.
                column: location.column.filter(|column| *column != 0),
            });
        }
        Ok(found)
    }
}
