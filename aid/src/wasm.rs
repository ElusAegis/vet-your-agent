//! The check for a web page, without a binding generator (`README.md` shows the JavaScript).

use std::cell::RefCell;

use crate::Aid;

thread_local! {
    /// The last answer, which stays until the next check.
    static LAST: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Room for `length` bytes that the page fills with the text.
#[no_mangle]
pub extern "C" fn alloc(length: usize) -> *mut u8 {
    Box::into_raw(vec![0_u8; length].into_boxed_slice()).cast()
}

/// Checks the text that the page wrote at `text`, and frees it. Returns the address of the answer: its length as four
/// bytes, little end first, then `{"hash":"0x..." or null,"errors":[{"path","message"}]}`. The answer stays
/// until the next call.
///
/// # Safety
/// `text` must come from [`alloc`] with this `length`, and be used once.
#[no_mangle]
pub unsafe extern "C" fn check(text: *mut u8, length: usize) -> *const u8 {
    // SAFETY: the caller gives what `alloc` returned for this length.
    let text = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(text, length)) };
    let answer = std::str::from_utf8(&text).map_or_else(
        |_| serde_json::json!({"hash": null, "errors": [{"path": "", "message": "is not UTF-8"}]}),
        |text| match Aid::parse(text) {
            Ok(aid) => {
                let hash: String = aid.hash.iter().map(|b| format!("{b:02x}")).collect();
                serde_json::json!({"hash": format!("0x{hash}"), "errors": []})
            }
            Err(errors) => serde_json::json!({"hash": null, "errors": errors}),
        },
    );
    let answer = answer.to_string();
    let mut bytes = u32::try_from(answer.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes()
        .to_vec();
    bytes.extend(answer.as_bytes());
    LAST.with_borrow_mut(|last| {
        *last = bytes;
        last.as_ptr()
    })
}
