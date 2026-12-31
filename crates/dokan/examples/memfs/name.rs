//! Names that compare without the case of ASCII letters.

use std::{
    borrow::Borrow,
    hash::{Hash, Hasher},
};

use widestring::{U16Str, U16String};

/// A borrowed name, for a search in a map with [`EntryName`] keys.
#[derive(Debug)]
#[repr(transparent)]
pub(crate) struct EntryNameRef(U16Str);

impl EntryNameRef {
    #[expect(unsafe_code, reason = "std has no safe cast to a transparent wrapper")]
    pub(crate) fn new(name: &U16Str) -> &Self {
        // SAFETY: `EntryNameRef` is a transparent wrapper of `U16Str`.
        unsafe { &*(std::ptr::from_ref(name) as *const Self) }
    }

    fn folded(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.as_slice().iter().map(|unit| match unit {
            0x41..=0x5A => unit + 0x20,
            unit => *unit,
        })
    }
}

impl PartialEq for EntryNameRef {
    fn eq(&self, other: &Self) -> bool {
        self.folded().eq(other.folded())
    }
}

impl Eq for EntryNameRef {}

impl Hash for EntryNameRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for unit in self.folded() {
            state.write_u16(unit);
        }
    }
}

/// The name of an entry or a stream, with the case that its creator used.
#[derive(Debug, Clone)]
pub(crate) struct EntryName(pub(crate) U16String);

impl Borrow<EntryNameRef> for EntryName {
    fn borrow(&self) -> &EntryNameRef {
        EntryNameRef::new(&self.0)
    }
}

impl PartialEq for EntryName {
    fn eq(&self, other: &Self) -> bool {
        EntryNameRef::new(&self.0) == EntryNameRef::new(&other.0)
    }
}

impl Eq for EntryName {}

impl Hash for EntryName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        EntryNameRef::new(&self.0).hash(state);
    }
}
