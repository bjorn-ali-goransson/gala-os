//! gala's installer (ROADMAP IN step 4): what both of its front ends
//! share, `gala setup` (the command, user/gala) and `installer.exe` (the
//! window, user/installer). The disks they list (`disks`), the install's
//! steps and their reports (`install`), the EFI system partition as a
//! FAT32 volume holding a release's files (`fat32`), and those files
//! read from a tar (`tar`), and the answer file of an unattended
//! install (`answer`). The system is behind `install::Platform`:
//! `win` on Windows and gala, a disk in memory in the host tests.
//! `no_std` with `alloc`.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod answer;
pub mod bootentry;
pub mod disks;
pub mod fat32;
pub mod fatadd;
pub mod install;
pub mod layout;
pub mod tar;
#[cfg(windows)]
pub mod win;
