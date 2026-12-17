//! Embedded GUI: single-page vanilla JS generated from /api/v1/schema.
//! The GUI is a client of the public API only (no privileged back door).
#[cfg(feature = "gui")]
pub const GUI_HTML: &str = include_str!("../assets/gui.html");
#[cfg(not(feature = "gui"))]
pub const GUI_HTML: &str = "<!doctype html><title>ForgeSoT</title><p>GUI not compiled in this build.</p>";
