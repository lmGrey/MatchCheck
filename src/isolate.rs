//! Windows process boundary for potentially blocking OS calls. Only a copy of
//! the current program can be launched. Its job ends on cancellation or exit.
//! The request never travels in process arguments, environment or temp files.
use crate::model::Issue;
use std::{
    fs::File,
    io::{Read, Write},
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::SECURITY_ATTRIBUTES,
    System::{JobObjects::*, Pipes::*, Threading::*},
};
const PIPE_SIZE: u32 = 8192;
const FRAME_LIMIT: usize = 3072;
const MARKER: &str = "--matchcheck-local";
type Result<T> = std::result::Result<T, Issue>;

fn success(result: i32) -> Result<()> {
    if result == 0 {
        Err(Issue::Failed)
    } else {
        Ok(())
    }
}

fn pipe() -> Result<(File, File)> {
    let attr = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: both unique handles are owned by the returned Files. These are
    // local, anonymous byte streams with no filesystem names.
    unsafe {
        success(CreatePipe(&mut read, &mut write, &attr, PIPE_SIZE))?;
        Ok((File::from_raw_handle(read), File::from_raw_handle(write)))
    }
}

fn job() -> Result<OwnedHandle> {
    // SAFETY: unnamed, non-inheritable job with one user-mode process.
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(Issue::Failed);
        }
        let owner = OwnedHandle::from_raw_handle(raw);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        success(SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        ))?;
        Ok(owner)
    }
}

/// Use an explicit inherited-handle list. No other files, streams or token
/// handles from the main process are passed to the worker.
struct Attributes(Vec<usize>);
impl Attributes {
    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
    fn with(handles: &[HANDLE], jobs: &[HANDLE]) -> Result<Self> {
        let mut n = 0usize;
        // SAFETY: first query size, then use aligned storage through CreateProcessW.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut n);
            if n == 0 || n > 16384 {
                return Err(Issue::Failed);
            }
            let mut buf = vec![0usize; n.div_ceil(size_of::<usize>())];
            success(InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast(),
                2,
                0,
                &mut n,
            ))?;
            let mut result = Self(buf);
            success(UpdateProcThreadAttribute(
                result.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            ))?;
            success(UpdateProcThreadAttribute(
                result.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                jobs.as_ptr().cast(),
                size_of_val(jobs),
                null_mut(),
                null(),
            ))?;
            Ok(result)
        }
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the attribute list owns its storage until deletion.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

fn parent_handle() -> Result<OwnedHandle> {
    let mut h = null_mut();
    // SAFETY: grant the worker only limited query rights to its own UI parent.
    unsafe {
        let p = GetCurrentProcess();
        success(DuplicateHandle(
            p,
            p,
            p,
            &mut h,
            PROCESS_QUERY_LIMITED_INFORMATION,
            1,
            0,
        ))?;
        Ok(OwnedHandle::from_raw_handle(h))
    }
}

/// Each run owns a separate cancellation signal. The GUI can interrupt its
/// single job immediately even while the coordinator is waiting on Windows.
#[derive(Default)]
pub struct Interrupt {
    stop: AtomicBool,
    active: Mutex<Weak<OwnedHandle>>,
}
impl Interrupt {
    pub fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
        let current = self.active.lock().ok().and_then(|h| h.upgrade());
        if let Some(job) = current {
            // SAFETY: only this run's own unnamed child job can be registered.
            unsafe {
                TerminateJobObject(job.as_raw_handle(), 2);
            }
        }
    }
    fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Acquire) {
            Err(Issue::Cancelled)
        } else {
            Ok(())
        }
    }
}

struct Child {
    job: Arc<OwnedHandle>,
    process: OwnedHandle,
    output: File,
}

impl Child {
    fn start(
        request: &str,
        interrupt: &Interrupt,
        status: &mut impl FnMut() -> Result<()>,
    ) -> Result<Self> {
        if request.is_empty() || request.len() > FRAME_LIMIT {
            return Err(Issue::TooLarge);
        }
        let exe = std::env::current_exe().map_err(|_| Issue::Failed)?;
        let image: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
        let job = Arc::new(job()?);
        *interrupt.active.lock().map_err(|_| Issue::Failed)? = Arc::downgrade(&job);
        let parent = parent_handle()?;
        let (input, mut send) = pipe()?;
        let (output, reply) = pipe()?;
        let inherited = [
            parent.as_raw_handle(),
            input.as_raw_handle(),
            reply.as_raw_handle(),
        ];
        let jobs = [job.as_raw_handle()];
        let mut attrs = Attributes::with(&inherited, &jobs)?;
        let cmd = format!(
            "matchcheck.exe {MARKER} {} {} {}",
            inherited[0] as usize, inherited[1] as usize, inherited[2] as usize
        );
        let mut line: Vec<u16> = cmd.encode_utf16().chain([0]).collect();
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of_val(&startup) as u32;
        startup.lpAttributeList = attrs.ptr();
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: exact executable path, no shell. All input fields and handle
        // owners outlive process creation. The worker cannot collect until it
        // receives the request, which is sent only after joining the job.
        status()?;
        let process = unsafe {
            success(CreateProcessW(
                image.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                null(),
                null(),
                &startup.StartupInfo,
                &mut pi,
            ))?;
            let process = OwnedHandle::from_raw_handle(pi.hProcess);
            drop(OwnedHandle::from_raw_handle(pi.hThread));
            process
        };
        drop(attrs);
        drop(input);
        drop(reply);
        let child = Self {
            job,
            process,
            output,
        };
        status()?;
        send.write_all(request.as_bytes())
            .map_err(|_| Issue::Failed)?;
        drop(send);
        Ok(child)
    }

    fn wait(mut self, mut status: impl FnMut() -> Result<()>) -> Result<String> {
        loop {
            status()?;
            // SAFETY: this is our own live child process handle.
            match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 30) } {
                WAIT_TIMEOUT => continue,
                WAIT_OBJECT_0 => break,
                _ => return Err(Issue::Failed),
            }
        }
        status()?;
        let mut code = 0;
        // SAFETY: child is signaled and output is no longer being written.
        success(unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) })?;
        if code != 0 {
            return Err(Issue::Failed);
        }
        let mut s = String::new();
        (&mut self.output)
            .take(FRAME_LIMIT as u64 + 1)
            .read_to_string(&mut s)
            .map_err(|_| Issue::Malformed)?;
        if s.len() > FRAME_LIMIT || s.is_empty() {
            return Err(Issue::Malformed);
        }
        status()?;
        Ok(s)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: only our process and associated kill-on-close job. The GUI
        // never waits here. A bounded wait lets Windows tear down a busy job.
        unsafe {
            if WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT {
                TerminateJobObject(self.job.as_raw_handle(), 2);
                WaitForSingleObject(self.process.as_raw_handle(), 350);
            }
        }
    }
}

pub fn call(
    request: &str,
    deadline: Duration,
    status: impl FnMut() -> Result<()>,
) -> Result<String> {
    call_guarded(request, deadline, &Interrupt::default(), status)
}
pub fn call_guarded(
    request: &str,
    deadline: Duration,
    interrupt: &Interrupt,
    mut status: impl FnMut() -> Result<()>,
) -> Result<String> {
    let start = Instant::now();
    let mut poll = || {
        interrupt.check()?;
        status()?;
        if start.elapsed() >= deadline {
            return Err(Issue::TimedOut);
        }
        interrupt.check()
    };
    poll()?;
    Child::start(request, interrupt, &mut poll)?.wait(poll)
}

fn image_path(h: HANDLE) -> Result<Vec<u16>> {
    let mut bytes = vec![0u16; 32768];
    let mut len = bytes.len() as u32;
    // SAFETY: inherited limited-query parent handle or this process's pseudo-handle.
    success(unsafe { QueryFullProcessImageNameW(h, 0, bytes.as_mut_ptr(), &mut len) })?;
    if len == 0 || len as usize >= bytes.len() {
        return Err(Issue::Failed);
    }
    bytes.truncate(len as usize);
    Ok(bytes)
}

/// A plain invocation, double click, command-line path or pasted code cannot
/// start a collector. Require two inherited pipes made by this same UI image.
fn serve(args: &[String], evaluate: impl FnOnce(&str) -> Result<String>) -> Result<()> {
    if args.len() != 4 || args[0] != MARKER {
        return Err(Issue::Denied);
    }
    let mut hs = [null_mut(); 3];
    for (n, s) in args[1..].iter().enumerate() {
        let raw = s.parse::<usize>().map_err(|_| Issue::Denied)?;
        if raw == 0 || raw >= isize::MAX as usize || hs.contains(&(raw as HANDLE)) {
            return Err(Issue::Denied);
        }
        hs[n] = raw as HANDLE;
    }
    let [parent, input, output] = hs;
    // SAFETY: OS queries validate handle types before ownership is taken. A
    // failed check refuses worker startup. No system process discovery here.
    unsafe {
        let mut owner = 0;
        let parent_id = GetProcessId(parent);
        if parent_id == 0 || parent_id == GetCurrentProcessId() {
            return Err(Issue::Denied);
        }
        for handle in [input, output] {
            if GetNamedPipeServerProcessId(handle, &mut owner) == 0 || owner != parent_id {
                return Err(Issue::Denied);
            }
        }
        if image_path(parent)? != image_path(GetCurrentProcess())? {
            return Err(Issue::Denied);
        }
    }
    // SAFETY: distinct pipe handles explicitly inherited by this worker.
    let mut request = String::new();
    let mut reply = unsafe { File::from_raw_handle(output) };
    unsafe { File::from_raw_handle(input) }
        .take(FRAME_LIMIT as u64 + 1)
        .read_to_string(&mut request)
        .map_err(|_| Issue::Failed)?;
    if request.is_empty() || request.len() > FRAME_LIMIT {
        return Err(Issue::Malformed);
    }
    let mut in_job = 0;
    // SAFETY: the parent assigns the job before it sends this request.
    success(unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) })?;
    if in_job == 0 {
        return Err(Issue::Denied);
    }
    let data = evaluate(&request)?;
    if data.len() > FRAME_LIMIT {
        return Err(Issue::TooLarge);
    }
    reply
        .write_all(data.as_bytes())
        .map_err(|_| Issue::Failed)?;
    Ok(())
}

pub fn worker_entry(evaluate: impl FnOnce(&str) -> Result<String>) -> Option<i32> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .take(5)
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    if args.is_empty() {
        None
    } else {
        Some(if serve(&args, evaluate).is_ok() { 0 } else { 2 })
    }
}
