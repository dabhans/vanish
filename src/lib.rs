//! Vanish engine: lists installed software, runs uninstallers, finds what they
//! left behind and removes it with a way back.

pub mod env;
pub mod inventory;
pub mod model;
pub mod orphans;
pub mod remove;
pub mod safety;
pub mod scan;
pub mod sys;
pub mod uninstall;
pub mod update;
