#![no_std]
#[cfg(feature = "station")]
use biscuit_embedded::{Decision, Root, Workspace, verify};
#[cfg(feature = "station")]
#[path = "../../examples/common/mod.rs"]
mod station;

const CASES: [&[u8]; 3] = [
    include_bytes!("../../tests/data/1.bc"),
    include_bytes!("../../tests/data/3.bc"),
    include_bytes!("../../tests/data/6.bc"),
];
const KEY: &[u8; 32] = include_bytes!("../../tests/data/root.pub");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: ESP-IDF provides the non-returning C abort function.
    unsafe { abort() }
}
#[unsafe(no_mangle)]
pub extern "C" fn workspace_bytes() -> usize {
    #[cfg(feature = "station")]
    {
        core::mem::size_of::<Workspace>()
    }
    #[cfg(not(feature = "station"))]
    {
        0
    }
}

/// # Safety
/// Called exclusively by the single main task in main.c. Do not call concurrently
/// or reenter from interrupt handlers. All test inputs reside in static storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bench_once(index: u32) -> i32 {
    let Some(&raw) = CASES.get(index as usize / 3) else {
        return -1;
    };
    let raw = core::hint::black_box(raw);
    let key = core::hint::black_box(KEY);
    #[cfg(not(feature = "station"))]
    {
        i32::from(raw.is_empty() || key.is_empty())
    }
    #[cfg(feature = "station")]
    {
        #[cfg(not(feature = "local"))]
        // SAFETY: the C loop is the only caller and runs serially. No reference escapes.
        let (scratch, w) = unsafe {
            static mut SCRATCH: [u8; 512] = [0; 512];
            static mut STORE: Workspace<'static> = Workspace::new();
            let scratch = &raw mut SCRATCH;
            let store = &raw mut STORE;
            (&mut *scratch, &mut *store)
        };
        #[cfg(feature = "local")]
        let (scratch, w) = (&mut [0u8; 512], &mut const { Workspace::new() });
        let Ok(v) = verify(raw, Root::new(key), &[], scratch) else {
            return 1;
        };
        if index.is_multiple_of(3) {
            return i32::from(w.decode(&v).is_err());
        }
        let op = if index % 3 == 1 {
            "read"
        } else if index < 3 {
            "erase"
        } else {
            "record"
        };
        let result = station::decide(w, &v, op);
        match (index % 3, result) {
            (1, Ok(Decision::Allow { policy: 0 })) => 0,
            (2, Ok(Decision::NoMatch)) if index < 3 => 0,
            (2, Ok(Decision::FailedCheck { check: 0 })) if index >= 3 => 0,
            _ => 2,
        }
    }
}
