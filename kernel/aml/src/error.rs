//! What can go wrong while a table is loaded or a method runs. Every
//! error carries where it happened (the table and the byte offset in it)
//! and, once it reaches the caller, the method it happened in; the
//! interpreter keeps the last few (`Interpreter::last_errors`) for the
//! state dump. Nothing here panics: a broken or hostile table only ever
//! ends the method (or the definition) it is in.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The bytes end inside an opcode, a name or a package length.
    Truncated,
    /// An opcode the specification does not define (the byte, or 0x5bNN).
    BadOpcode(u16),
    /// A package length that reaches past what contains it.
    BadLength,
    /// A name segment with a character names cannot have.
    BadName,
    /// A name that resolves to nothing (its last segment).
    NotFound([u8; 4]),
    /// A name defined twice in one scope.
    AlreadyExists([u8; 4]),
    /// A scope's parent does not exist.
    NoParent,
    /// An operand of the wrong type for the operator.
    WrongType,
    DivideByZero,
    /// An index past the end of a buffer, string or package.
    IndexOutOfRange,
    /// A reference whose object is gone (a local of a method that returned).
    StaleReference,
    /// The evaluation took more steps than its budget allows.
    StepBudget,
    /// Calls or expressions nested deeper than allowed.
    TooDeep,
    /// A While ran more iterations than allowed.
    LoopLimit,
    OutOfMemory,
    /// A field outside its operation region.
    RegionBounds,
    /// The platform refused or failed an access (the space id).
    Access(u8),
    /// A method called with more arguments than it takes, or a native
    /// method with fewer.
    ArgCount,
    /// The table asked to stop the machine (Fatal: type, code).
    Fatal(u8, u32),
    /// Defined by the specification, not done by gala (what).
    Unsupported(&'static str),
    /// A buffer, string or package larger than the interpreter allows.
    TooLarge,
    /// A name with more segments than the interpreter keeps.
    NameTooLong,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::Truncated => f.write_str("the bytes end inside a term"),
            ErrorKind::BadOpcode(op) if *op > 0xff => {
                write!(f, "unknown opcode 0x5b {:#04x}", op & 0xff)
            }
            ErrorKind::BadOpcode(op) => write!(f, "unknown opcode {op:#04x}"),
            ErrorKind::BadLength => f.write_str("a package length reaches past its container"),
            ErrorKind::BadName => f.write_str("a malformed name"),
            ErrorKind::NotFound(seg) => write!(f, "{} not found", crate::name::SegText(*seg)),
            ErrorKind::AlreadyExists(seg) => {
                write!(f, "{} defined twice", crate::name::SegText(*seg))
            }
            ErrorKind::NoParent => f.write_str("the scope a name is to go in does not exist"),
            ErrorKind::WrongType => f.write_str("an operand of the wrong type"),
            ErrorKind::DivideByZero => f.write_str("a division by zero"),
            ErrorKind::IndexOutOfRange => f.write_str("an index past the end"),
            ErrorKind::StaleReference => f.write_str("a reference to an object that is gone"),
            ErrorKind::StepBudget => {
                f.write_str("the step budget is spent (a loop that does not end?)")
            }
            ErrorKind::TooDeep => f.write_str("nested too deep"),
            ErrorKind::LoopLimit => f.write_str("a While ran past its iteration limit"),
            ErrorKind::OutOfMemory => f.write_str("out of memory"),
            ErrorKind::RegionBounds => f.write_str("a field outside its operation region"),
            ErrorKind::Access(space) => {
                write!(f, "the platform refused an access to address space {space}")
            }
            ErrorKind::ArgCount => f.write_str("the wrong number of arguments"),
            ErrorKind::Fatal(ty, code) => write!(f, "Fatal (type {ty:#x}, code {code:#x})"),
            ErrorKind::Unsupported(what) => write!(f, "{what} is not supported"),
            ErrorKind::TooLarge => f.write_str("an object larger than the interpreter allows"),
            ErrorKind::NameTooLong => f.write_str("a name with too many segments"),
        }
    }
}

/// An error and where it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    /// The table's index in load order (0 the DSDT).
    pub table: u16,
    /// The byte offset in the table (from its header's start).
    pub offset: u32,
    /// The method being run (None: a definition block's own code).
    pub method: Option<crate::NodeId>,
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Error { kind, table: u16::MAX, offset: 0, method: None }
    }
}
