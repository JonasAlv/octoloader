use std::ffi::{CString, c_void};
use std::path::Path;

const CREATE_SUSPENDED: u32 = 0x0000_0004;
const MEM_COMMIT: u32 = 0x0000_1000;
const MEM_RESERVE: u32 = 0x0000_2000;
const MEM_RELEASE: u32 = 0x0000_8000;
const PAGE_READWRITE: u32 = 0x04;
const INFINITE: u32 = 0xFFFF_FFFF;
const MB_OK_ERROR: u32 = 0x0000_0010;

#[repr(C)]
struct StartupInfoA {
    cb: u32,
    lp_reserved: *mut u8,
    lp_desktop: *mut u8,
    lp_title: *mut u8,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessA(
        lp_application_name: *const i8,
        lp_command_line: *mut i8,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *mut c_void,
        lp_current_directory: *const i8,
        lp_startup_info: *mut StartupInfoA,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn VirtualAllocEx(
        h_process: *mut c_void,
        lp_address: *mut c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    fn VirtualFreeEx(
        h_process: *mut c_void,
        lp_address: *mut c_void,
        dw_size: usize,
        dw_free_type: u32,
    ) -> i32;
    fn WriteProcessMemory(
        h_process: *mut c_void,
        lp_base_address: *mut c_void,
        lp_buffer: *const c_void,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> i32;
    fn GetModuleHandleA(lp_module_name: *const i8) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const i8) -> *mut c_void;
    fn CreateRemoteThread(
        h_process: *mut c_void,
        lp_thread_attributes: *mut c_void,
        dw_stack_size: usize,
        lp_start_address: *mut c_void,
        lp_parameter: *mut c_void,
        dw_creation_flags: u32,
        lp_thread_id: *mut u32,
    ) -> *mut c_void;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn ResumeThread(h_thread: *mut c_void) -> u32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxA(
        h_wnd: *mut c_void,
        lp_text: *const i8,
        lp_caption: *const i8,
        u_type: u32,
    ) -> i32;
}

pub fn show_error(title: &str, msg: &str) {
    let Ok(c_title) = CString::new(title) else {
        return;
    };
    let Ok(c_msg) = CString::new(msg) else {
        return;
    };
    // SAFETY: Both CStrings are valid NUL-terminated ASCII/ANSI buffers for the duration of MessageBoxA.
    unsafe {
        MessageBoxA(
            std::ptr::null_mut(),
            c_msg.as_ptr(),
            c_title.as_ptr(),
            MB_OK_ERROR,
        );
    }
}

pub fn launch_and_inject(
    game_dir: &Path,
    target_exe: &Path,
    dlls: &[String],
) -> Result<(), String> {
    if !target_exe.is_file() {
        return Err(format!(
            "Target executable not found: {}",
            target_exe.display()
        ));
    }

    let c_exe = CString::new(target_exe.to_string_lossy().as_bytes())
        .map_err(|_| "Target path contains NUL byte".to_string())?;
    let c_dir = CString::new(game_dir.to_string_lossy().as_bytes())
        .map_err(|_| "Game directory contains NUL byte".to_string())?;

    // SAFETY: StartupInfoA and ProcessInformation are plain C structs initialized with valid sizes/zeroes.
    let mut si: StartupInfoA = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<StartupInfoA>() as u32;
    // SAFETY: ProcessInformation is zero-initialized before passing to CreateProcessA.
    let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };

    // SAFETY: c_exe and c_dir are valid NUL-terminated CStrings; si/pi are valid mutable pointers.
    let created = unsafe {
        CreateProcessA(
            c_exe.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_SUSPENDED,
            std::ptr::null_mut(),
            c_dir.as_ptr(),
            &mut si,
            &mut pi,
        )
    };
    if created == 0 {
        return Err(format!(
            "CreateProcessA failed for {}",
            target_exe.display()
        ));
    }

    let inject_res = inject_all(pi.h_process, game_dir, dlls);
    if let Err(err) = inject_res {
        // SAFETY: pi.h_process and pi.h_thread are valid handles returned by CreateProcessA.
        unsafe {
            TerminateProcess(pi.h_process, 1);
            CloseHandle(pi.h_thread);
            CloseHandle(pi.h_process);
        }
        return Err(err);
    }

    // SAFETY: pi.h_thread and pi.h_process are valid handles; ResumeThread starts WoW's main thread.
    unsafe {
        ResumeThread(pi.h_thread);
        CloseHandle(pi.h_thread);
        CloseHandle(pi.h_process);
    }
    Ok(())
}

fn inject_all(h_process: *mut c_void, game_dir: &Path, dlls: &[String]) -> Result<(), String> {
    if dlls.is_empty() {
        return Ok(());
    }

    let c_kernel32 = CString::new("kernel32.dll").map_err(|_| "NUL error".to_string())?;
    let c_load_lib = CString::new("LoadLibraryA").map_err(|_| "NUL error".to_string())?;

    // SAFETY: kernel32.dll is always loaded in Win32 processes; GetProcAddress returns LoadLibraryA.
    let load_library_addr = unsafe {
        let h_mod = GetModuleHandleA(c_kernel32.as_ptr());
        if h_mod.is_null() {
            return Err("GetModuleHandleA(kernel32.dll) failed".to_string());
        }
        GetProcAddress(h_mod, c_load_lib.as_ptr())
    };
    if load_library_addr.is_null() {
        return Err("GetProcAddress(LoadLibraryA) failed".to_string());
    }

    for dll in dlls {
        let dll_path = {
            let p = Path::new(dll);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                game_dir.join(p)
            }
        };
        if !dll_path.is_file() {
            return Err(format!(
                "DLL listed in dlls.txt not found: {}",
                dll_path.display()
            ));
        }

        let c_dll = CString::new(dll_path.to_string_lossy().as_bytes())
            .map_err(|_| "DLL path contains NUL byte".to_string())?;
        let bytes = c_dll.as_bytes_with_nul();

        // SAFETY: h_process is a valid suspended process handle; VirtualAllocEx reserves remote buffer.
        let remote_mem = unsafe {
            VirtualAllocEx(
                h_process,
                std::ptr::null_mut(),
                bytes.len(),
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote_mem.is_null() {
            return Err(format!("VirtualAllocEx failed for {dll}"));
        }

        let mut written = 0usize;
        // SAFETY: remote_mem was just allocated with bytes.len() bytes in h_process.
        let ok = unsafe {
            WriteProcessMemory(
                h_process,
                remote_mem,
                bytes.as_ptr().cast(),
                bytes.len(),
                &mut written,
            )
        };
        if ok == 0 || written != bytes.len() {
            // SAFETY: remote_mem is valid in h_process.
            unsafe {
                VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            }
            return Err(format!("WriteProcessMemory failed for {dll}"));
        }

        // SAFETY: load_library_addr (LoadLibraryA) and remote_mem match LPTHREAD_START_ROUTINE(LPVOID).
        let h_thread = unsafe {
            CreateRemoteThread(
                h_process,
                std::ptr::null_mut(),
                0,
                load_library_addr,
                remote_mem,
                0,
                std::ptr::null_mut(),
            )
        };
        if h_thread.is_null() {
            // SAFETY: remote_mem is valid in h_process.
            unsafe {
                VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            }
            return Err(format!("CreateRemoteThread failed for {dll}"));
        }

        // SAFETY: h_thread is a valid thread handle; wait for LoadLibraryA to complete before freeing.
        unsafe {
            WaitForSingleObject(h_thread, INFINITE);
            CloseHandle(h_thread);
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
        }
    }

    Ok(())
}
