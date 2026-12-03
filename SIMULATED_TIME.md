# QUICHE: Simulated-Time Support

This repository contains a modified QUICHE crate that introduces support for externally controlled simulated time. It is intended for integration with discrete-event network simulators such as ns-3.

## 1. Problem Statement

QUICHE uses Rust's `Instant::now()` to obtain timestamps for internal operations, including packet processing, recovery, and congestion control.

In a discrete-event simulator such as ns-3, time is controlled by the simulator rather than the operating system. QUICHE's internal clock must therefore be synchronized with the simulator's notion of time.

This implementation introduces a configurable clock abstraction that allows QUICHE to operate using externally supplied simulated time.

## 2. Implementation

The implementation introduces the following changes:

### New clock module

A new file, `src/clock.rs`, implements the clock abstraction using a `Clock` struct with the following main functions:

- `now()` – Returns the current time according to the selected clock mode.
- `set_simulated_time_us(time_us)` – Enables simulated-clock mode and updates the simulated time in microseconds.
- `since_simulated_epoch(time)` – Converts an `Instant` into an offset from the simulated epoch when simulated time is enabled.

A single process-wide clock instance is shared across all QUICHE connections. Once simulated-clock mode is enabled, it cannot be switched back to the real system clock. Therefore, the first call to `set_simulated_time_us()` should happen before creating any QUICHE connection.

QUICHE requires time to move forward monotonically. Updates smaller than the current simulated time are ignored.

### Module registration

The new module is registered in `src/lib.rs`, alongside the existing module declarations:

```rust
mod clock;
```

The module does not need to be declared `pub` because it is accessed internally within the same Rust crate.

### C FFI interface

The simulated-time function is exposed through QUICHE's C FFI in `src/ffi.rs`:

```rust
#[no_mangle]
pub extern "C" fn quiche_set_simulated_time_us(time_us: u64) {
    clock::set_simulated_time_us(time_us);
}
```

Its declaration is added to `include/quiche.h`:

```c
void quiche_set_simulated_time_us(uint64_t time_us);
```

This allows external applications to update QUICHE's internal clock through its C interface.

The function should be called:
- Before creating any QUICHE connection, to enable simulated-clock mode.
- Whenever the external simulator's clock advances.
- Before calling QUICHE APIs that depend on the current time, such as `quiche_conn_recv()`, `quiche_conn_send()`, and `quiche_conn_on_timeout()`.

Simulated time applies to every connection in the process and must never move backwards.

### Replacing direct system-clock access

Existing production-code calls to `Instant::now()` are replaced with the new clock abstraction so that internal QUICHE operations use the configurable clock.

For the source revision used in this implementation, **19 replacements across 8 Rust files** were made.

To identify direct system-clock accesses in another QUICHE revision, use:

```bash
grep -rn "Instant::now()" . --include="*.rs"
```

Inspect the results before applying replacements, since line numbers and source locations may differ between revisions.

### Pacing timestamp conversion

The `std_time_to_c()` function in `src/ffi.rs` is updated to report `quiche_send_info.at` in the simulated-time timeline when simulated time is enabled.

This is important because QUICHE uses pacing timestamps to indicate when packets should be sent. Without this conversion, the timestamps would remain tied to the real system clock and would not correspond to the simulator's timeline.

The conversion currently applies to platforms using `timespec`. On macOS, iOS, and Windows, the existing implementation returns zero, so this simulated-time pacing conversion is currently limited to supported Unix-like platforms such as Linux.

## 3. Using This Repository

This repository contains the modified `quiche/` crate, not the complete Cloudflare QUICHE workspace.

To integrate it:

1. Clone the original Cloudflare QUICHE repository.
2. Clone this repository separately.
3. Back up or rename the original `quiche/` directory.
4. Place the contents of this repository into the original workspace's `quiche/` directory.

The original workspace provides the Cargo configuration and supporting dependencies required to build the crate.

**If you use this repository, the simulated-time changes are already integrated.** You do not need to repeat the implementation steps.

Original upstream repository: https://github.com/cloudflare/quiche

## 4. Build

From the original QUICHE workspace root:

```bash
cd quiche
cargo build --release --features ffi
```

The build produces the QUICHE libraries in the workspace's `target/release/` directory.

## 5. Run Clock Tests

From the `quiche/` crate directory:

```bash
cargo test --lib clock::tests
```

This runs the unit tests covering:
- Real-time clock operation by default.
- Simulated-time updates.
- Monotonicity of simulated time.

The tests use independent `Clock` instances to avoid interference when tests run in parallel.

## 6. Verify the Exported C Function

From the `quiche/` directory, run:

```bash
nm -D ../target/release/libquiche.so | grep simulated_time
```

The output should contain the symbol:

```text
T quiche_set_simulated_time_us
```

The `T` indicates that the function is defined in the library's text section. Its presence confirms that the simulated-time function is exported in the shared library.

## 7. Build Outputs

| File | Description |
|---|---|
| `libquiche.a` | Static library |
| `libquiche.so` | Shared (dynamic) library |

The shared library can be inspected using `nm -D` to verify dynamically exported symbols.

## 8. Scope and Future Considerations

This repository covers the QUICHE-side simulated-clock implementation only.

The ns-3 wrapper, simulator event scheduling, and network topology configuration are maintained separately.

**Time resolution:** The current API uses microseconds (`quiche_set_simulated_time_us`). Nanosecond-level simulated-time support has not been implemented. Supporting nanoseconds through an API such as `quiche_set_simulated_time_ns()` could be considered in a future change, particularly for high-speed simulations where sub-microsecond pacing precision is important.
