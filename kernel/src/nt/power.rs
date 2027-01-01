//! The machine turned off or restarted, for a program
//! (NtShutdownSystem, `syscalls::power_calls`) or for the power button
//! (`acpi`'s SCI: Windows' default action for it is to shut down), and
//! the power source and battery a program reads (NtPowerInformation's
//! SystemBatteryState, through `platform::power_status`), and the sleep
//! a program asks for (NtInitiatePowerAction, under powrprof's
//! SetSuspendState: `sleep`, answered by `sleep_refused`, or carried
//! across the sleep's handover as done). ARCHITECTURE "ACPI in the
//! kernel", "Sleep (S3)".

use super::platform;
use crate::events::{self, Category};

/// Who asks for the machine to go.
#[derive(Clone, Copy, Debug)]
pub enum Cause {
    /// A process (its id and name), through NtShutdownSystem's action.
    Process(u64, &'static str, u64),
    /// The power button (ACPI's fixed event or its control-method
    /// device's Notify 0x80).
    PowerButton,
}

impl core::fmt::Display for Cause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Cause::Process(pid, name, _) => write!(f, "pid {pid} ({name})"),
            Cause::PowerButton => f.write_str("the power button"),
        }
    }
}

/// Writes C: back, emits the event and turns the machine off (`reboot`:
/// restarts it); returns only when the platform did not, with why
/// (logged).
pub fn shut_down(cause: Cause, reboot: bool, what: &str) -> &'static str {
    let kind = if reboot { "restart" } else { "shutdown" };
    match cause {
        Cause::Process(pid, _, action) => {
            events::emit(Category::Process, kind, format_args!(r#""pid":{pid},"action":{action}"#))
        }
        Cause::PowerButton => {
            events::emit(Category::Process, kind, format_args!(r#""by":"power button""#))
        }
    }
    // What programs wrote is on the disk before the machine goes.
    super::persist::flush(super::persist::Cause::Shutdown);
    crate::info!("power: {cause} asks to {what} the machine (C: written back)");
    if reboot {
        platform::restart();
        crate::error!("power: the machine did not restart");
        "the machine did not restart"
    } else {
        let why = platform::power_off();
        crate::error!("power: the machine did not turn off: {why}");
        why
    }
}

/// The power button was pressed: Windows' default action ("When I press
/// the power button: Shut down"), on a thread of its own (the caller is
/// the acpi thread, which turning off needs).
pub fn power_button() {
    if !platform::power_off_offered() {
        crate::warn!("power: the power button: this platform cannot turn the machine off");
        return;
    }
    crate::info!("power: the power button: shutting down (Windows' default action)");
    if let Err(e) = platform::spawn("shutdown", button_thread, 0) {
        crate::warn!("power: the power button: no thread to shut down on ({e:?})");
    }
}

fn button_thread(_: usize) {
    shut_down(Cause::PowerButton, false, "turn off");
}

/// The sleep programs wait for (NtInitiatePowerAction, synchronous): the
/// event they wait on and, once signalled, the answer (a refusal's; a
/// sleep that happens is seen by the waiters as their call's return
/// after the wake: the handover carries them as done).
static SLEEP_WAIT: crate::sync::IrqMutex<
    Option<(super::object::ObjectRef, super::status::NtStatus)>,
> = crate::sync::IrqMutex::named("nt.power.sleep", None);

/// `pid` (`name`) asks the machine to sleep: the event to wait on for a
/// refusal (`sleep_answer` then says it), or why it cannot be asked.
pub fn sleep(pid: u64, name: &str) -> Result<super::object::ObjectRef, &'static str> {
    use super::object::{Event, EventType, KObject, ObjectBody};
    use super::wait::Dispatcher;
    events::emit(Category::Process, "sleep", format_args!(r#""pid":{pid}"#));
    crate::info!("power: pid {pid} ({name}) asks the machine to sleep (NtInitiatePowerAction)");
    let event = {
        let mut w = SLEEP_WAIT.lock();
        match w.as_ref() {
            // One asked before and not answered yet: the same answer.
            Some((e, _)) if e.dispatcher().is_some_and(|d| d.signal_state() <= 0) => e.clone(),
            _ => {
                let e = KObject::new(ObjectBody::Event(Event {
                    kind: EventType::Notification,
                    dispatcher: Dispatcher::new(0),
                }))
                .map_err(|_| "no memory")?;
                *w = Some((e.clone(), super::status::NtStatus::SUCCESS));
                e
            }
        }
    };
    platform::request_sleep("a program (NtInitiatePowerAction: SetSuspendState)")?;
    Ok(event)
}

/// The sleep asked for did not happen (refused, or given up before the
/// point of no return): the programs waiting for it are answered
/// `status`.
pub fn sleep_refused(status: super::status::NtStatus) {
    let w = SLEEP_WAIT.lock().as_mut().map(|(e, s)| {
        *s = status;
        e.clone()
    });
    if let Some(e) = w {
        super::wait::set_signal(&e, 1);
    }
}

/// The answer the waiters of `sleep` get once its event is signalled.
pub fn sleep_answer() -> super::status::NtStatus {
    SLEEP_WAIT.lock().as_ref().map_or(super::status::NtStatus::SUCCESS, |(_, s)| *s)
}
