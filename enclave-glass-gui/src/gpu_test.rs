//! One GPU for all tests.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rust_glass::headless::Headless;

static GPU: Mutex<()> = Mutex::new(());

/// A headless window. Tests with one run after each other: the Vulkan loader crashes when a
/// process creates and destroys several devices at the same time while the validation layer is on.
/// The app has only one.
pub struct GpuTest {
    window: Headless,
    // Dropped after the window.
    _turn: MutexGuard<'static, ()>,
}

impl GpuTest {
    pub fn new(width: u32, height: u32, pixels_per_point: f32) -> Self {
        let turn = GPU.lock().unwrap_or_else(PoisonError::into_inner);
        Self { window: Headless::new(width, height, pixels_per_point).expect("headless vulkan"), _turn: turn }
    }
}

impl Deref for GpuTest {
    type Target = Headless;
    fn deref(&self) -> &Headless {
        &self.window
    }
}

impl DerefMut for GpuTest {
    fn deref_mut(&mut self) -> &mut Headless {
        &mut self.window
    }
}
