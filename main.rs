#![cfg_attr(not(windows), allow(dead_code))]
#[cfg(not(windows))]
fn main() { eprintln!("This application requires Windows / WinPE x64."); }

#[cfg(windows)]
mod win {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ffi::OsStr, ptr::null_mut, sync::{Mutex,OnceLock}, thread, process::Command, path::{Path,PathBuf}, fs, time::Instant};
    type HWND = *mut c_void;
    type HINSTANCE = *mut c_void;
    type HMENU = *mut c_void;
    type HBRUSH = *mut c_void;
    type LPCWSTR = *const u16;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    const WM_DESTROY:u32=2; const WM_COMMAND:u32=0x111; const WM_APP:u32=0x8000;
    const WS_OVERLAPPEDWINDOW:u32=0x00cf0000; const WS_VISIBLE:u32=0x10000000;
    const WS_CHILD:u32=0x40000000; const WS_VSCROLL:u32=0x00200000;
    const ES_MULTILINE:u32=4; const ES_AUTOVSCROLL:u32=0x40; const ES_READONLY:u32=0x800;
    const SW_SHOW:i32=5; const WM_SETTEXT:u32=12; const DRIVE_FIXED:u32=3; const DRIVE_REMOVABLE:u32=2;
    #[repr(C)] struct WndClass { style:u32, proc:Option<unsafe extern "system" fn(HWND,u32,WPARAM,LPARAM)->LRESULT>, cls_extra:i32, wnd_extra:i32, instance:HINSTANCE, icon:*mut c_void, cursor:*mut c_void, background:HBRUSH, menu_name:LPCWSTR, class_name:LPCWSTR }
    #[repr(C)] struct Msg { hwnd:HWND, message:u32, wparam:WPARAM, lparam:LPARAM, time:u32, pt_x:i32, pt_y:i32, private:u32 }
    #[link(name="user32")]
    extern "system" {
        fn RegisterClassW(c:*const WndClass)->u16;
        fn CreateWindowExW(ex:u32, class:LPCWSTR, title:LPCWSTR, style:u32, x:i32,y:i32,w:i32,h:i32,parent:HWND,menu:HMENU,instance:HINSTANCE,param:*mut c_void)->HWND;
        fn DefWindowProcW(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT;
        fn ShowWindow(hwnd:HWND,cmd:i32)->i32;
        fn UpdateWindow(hwnd:HWND)->i32;
        fn GetMessageW(msg:*mut Msg,hwnd:HWND,min:u32,max:u32)->i32;
        fn TranslateMessage(msg:*const Msg)->i32;
        fn DispatchMessageW(msg:*const Msg)->LRESULT;
        fn PostQuitMessage(code:i32);
        fn PostMessageW(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->i32;
        fn SendMessageW(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT;
        fn MessageBoxW(hwnd:HWND,text:LPCWSTR,title:LPCWSTR,kind:u32)->i32;
    }
    #[link(name="kernel32")]
    extern "system" {
        fn GetModuleHandleW(name:LPCWSTR)->HINSTANCE;
        fn GetLogicalDrives()->u32;
        fn GetDriveTypeW(path:LPCWSTR)->u32;
    }
    static OUTPUT:OnceLock<Mutex<String>>=OnceLock::new();
    static EDIT:OnceLock<usize>=OnceLock::new();
    static TARGET:OnceLock<PathBuf>=OnceLock::new();
    fn wide(s:&str)->Vec<u16>{ OsStr::new(s).encode_wide().chain(Some(0)).collect() }
    fn log(hwnd:HWND, text:&str){
        let lock=OUTPUT.get_or_init(||Mutex::new(String::new()));
        if let Ok(mut s)=lock.lock(){s.push_str(text);s.push_str("\r\n");}
        unsafe { PostMessageW(hwnd,WM_APP+1,0,0); }
    }
    fn drives()->Vec<(String,u32)>{
        let mask=unsafe{GetLogicalDrives()}; let mut found=Vec::new();
        for i in 0..26 {if mask&(1<<i)!=0 {let d=format!("{}:\\",(b'A'+i as u8) as char); let kind=unsafe{GetDriveTypeW(wide(&d).as_ptr())};if kind==DRIVE_FIXED||kind==DRIVE_REMOVABLE{found.push((d,kind));}}} found
    }
    fn locate_engine()->Option<PathBuf>{
        let mut choices=Vec::new();
        if let Ok(home)=std::env::current_exe(){if let Some(p)=home.parent(){choices.push(p.join("clamav").join("clamscan.exe"));choices.push(p.join("clamscan.exe"));}}
        choices.push(PathBuf::from(r"C:\Program Files\ClamAV\clamscan.exe"));
        choices.into_iter().find(|p|p.is_file())
    }
    fn check(hwnd:HWND){
        log(hwnd,"[A] Rust Win32 GUI: PASS (this window is running)");
        log(hwnd,&format!("OS environment: {}",std::env::var("SystemRoot").unwrap_or_else(|_|"unknown".into())));
        let list=drives();
        for (d,k) in &list {log(hwnd,&format!("Drive: {} type={}",d,if *k==DRIVE_REMOVABLE{"REMOVABLE"}else{"FIXED"}));}
        if list.is_empty(){log(hwnd,"[A] WARNING: No accessible fixed/removable drives");}
        let Some(engine)=locate_engine() else {log(hwnd,"[B] FAIL: clamav\\clamscan.exe not found next to application");return;};
        log(hwnd,&format!("ClamAV: {}",engine.display()));
        let db=engine.parent().unwrap().join("database");
        let db_ready=fs::read_dir(&db).ok().map(|entries|entries.filter_map(Result::ok).any(|e|e.path().extension().and_then(|x|x.to_str()).map(|x|matches!(x.to_ascii_lowercase().as_str(),"cvd"|"cld")).unwrap_or(false))).unwrap_or(false);
        if !db_ready {log(hwnd,"[B] FAIL: No .cvd/.cld signature database in clamav\\database");return;}
        log(hwnd,"[B] Offline signature database files: PRESENT (load still needs validation)");
        let start=Instant::now();
        let version=Command::new(&engine).arg("--version").output();
        match version {Ok(o) if o.status.success()=>log(hwnd,&format!("[B] Engine launched: {}",String::from_utf8_lossy(&o.stdout).trim())),Ok(o)=>{log(hwnd,&format!("[B] FAIL engine exit: {} {}",o.status,String::from_utf8_lossy(&o.stderr)));return;},Err(e)=>{log(hwnd,&format!("[B] FAIL to launch: {}",e));return;}}
        let target=TARGET.get().filter(|p|p.is_file()).cloned();
        let Some(target)=target else {log(hwnd,"[B] EICAR/target scan SKIPPED: supply an existing test-file path as first argument");return;};
        log(hwnd,&format!("Scanning test file: {}",target.display()));
        let result=Command::new(&engine).arg(format!("--database={}",db.display())).arg("--no-summary").arg(&target).output();
        match result {Ok(o)=>{
            let out=String::from_utf8_lossy(&o.stdout);let err=String::from_utf8_lossy(&o.stderr);
            for line in out.lines().chain(err.lines()).take(20){log(hwnd,line);}
            let verdict=match o.status.code(){Some(0)=>"CLEAN",Some(1)=>"DETECTED",_=>"ERROR"};
            log(hwnd,&format!("[B] Result: {} | elapsed {:.2}s",verdict,start.elapsed().as_secs_f64()));
        },Err(e)=>log(hwnd,&format!("[B] FAIL: {}",e))}
    }
    unsafe extern "system" fn window_proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT{
        match msg {
            WM_COMMAND if w&0xffff==101 => {let h=hwnd as usize;thread::spawn(move||check(h as HWND));0},
            WM_APP_PLUS_ONE => {if let (Some(edit),Some(lock))=(EDIT.get(),OUTPUT.get()){if let Ok(s)=lock.lock(){SendMessageW(*edit as HWND,WM_SETTEXT,0,wide(&s).as_ptr() as isize);}}0},
            WM_DESTROY=>{PostQuitMessage(0);0},
            _=>DefWindowProcW(hwnd,msg,w,l)
        }
    }
    const WM_APP_PLUS_ONE:u32=WM_APP+1;
    pub fn main(){
        if let Some(s)=std::env::args_os().nth(1){TARGET.set(PathBuf::from(s)).ok();}
        unsafe {
            let instance=GetModuleHandleW(std::ptr::null());let cls=wide("SecureScannerPOC");
            let wc=WndClass{style:0,proc:Some(window_proc),cls_extra:0,wnd_extra:0,instance,icon:null_mut(),cursor:null_mut(),background:6 as HBRUSH,menu_name:std::ptr::null(),class_name:cls.as_ptr()};
            if RegisterClassW(&wc)==0 {return;}
            let hwnd=CreateWindowExW(0,cls.as_ptr(),wide("WinPE Secure Scanner - Integrated A+B+C Test").as_ptr(),WS_OVERLAPPEDWINDOW|WS_VISIBLE,80,80,880,600,null_mut(),null_mut(),instance,null_mut());
            if hwnd.is_null(){MessageBoxW(null_mut(),wide("Window creation failed").as_ptr(),wide("Error").as_ptr(),0);return;}
            CreateWindowExW(0,wide("BUTTON").as_ptr(),wide("Run Integrated Test A+B+C").as_ptr(),WS_CHILD|WS_VISIBLE,16,14,270,40,hwnd,101 as HMENU,instance,null_mut());
            let edit=CreateWindowExW(0,wide("EDIT").as_ptr(),wide("Click Run Integrated Test A+B+C").as_ptr(),WS_CHILD|WS_VISIBLE|WS_VSCROLL|ES_MULTILINE|ES_AUTOVSCROLL|ES_READONLY,16,65,830,475,hwnd,null_mut(),instance,null_mut());
            EDIT.set(edit as usize).ok();ShowWindow(hwnd,SW_SHOW);UpdateWindow(hwnd);
            let mut msg=std::mem::zeroed::<Msg>();while GetMessageW(&mut msg,null_mut(),0,0)>0{TranslateMessage(&msg);DispatchMessageW(&msg);}
        }
    }
}
#[cfg(windows)]fn main(){win::main()}
