//! Names that compare without the case of ASCII letters.

use std::{
    borrow::Borrow,
    hash::{Hash, Hasher},
};

use widestring::{U16Str, U16String};

#[derive(Debug, Eq)]
#[repr(transparent)]
pub(crate) struct EntryNameRef(U16Str);

pub(crate) fn u16_tolower(c: u16) -> u16 {
    if c >= 'A' as u16 && c <= 'Z' as u16 {
        c + 'a' as u16 - 'A' as u16
    } else {
        c
    }
}

impl Hash for EntryNameRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for c in self.0.as_slice() {
            state.write_u16(u16_tolower(*c));
        }
    }
}

impl PartialEq for EntryNameRef {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() == other.0.len() {
            self.0
                .as_slice()
                .iter()
                .zip(other.0.as_slice())
                .all(|(c1, c2)| u16_tolower(*c1) == u16_tolower(*c2))
        } else {
            false
        }
    }
}

impl EntryNameRef {
    #[expect(unsafe_code, reason = "std has no safe cast to a transparent wrapper")]
    pub(crate) fn new(s: &U16Str) -> &Self {
        // SAFETY: `EntryNameRef` is a transparent wrapper of `U16Str`.
        unsafe { &*(std::ptr::from_ref(s) as *const Self) }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EntryName(pub(crate) U16String);

impl Borrow<EntryNameRef> for EntryName {
    fn borrow(&self) -> &EntryNameRef {
        EntryNameRef::new(&self.0)
    }
}

impl Hash for EntryName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Borrow::<EntryNameRef>::borrow(self).hash(state);
    }
}

impl PartialEq for EntryName {
    fn eq(&self, other: &Self) -> bool {
        Borrow::<EntryNameRef>::borrow(self).eq(other.borrow())
    }
}

impl Eq for EntryName {}
