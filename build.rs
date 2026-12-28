//! Build the Win32 resource without a network dependency. The icon and
//! version data live in the EXE. No files are opened from the launch folder.
use std::{env, fs, path::PathBuf, process::Command};

fn sdk_compiler() -> PathBuf {
    if let Some(rc) = env::var_os("RC") {
        let p = PathBuf::from(rc);
        assert!(
            p.is_absolute() && p.is_file(),
            "RC must specify an absolute path to rc.exe"
        );
        return p;
    }
    let dir =
        PathBuf::from(env::var_os("ProgramFiles(x86)").expect("Set RC to the Windows SDK rc.exe"))
            .join("Windows Kits/10/bin");
    fs::read_dir(dir)
        .expect("Windows SDK required")
        .flatten()
        .filter_map(|e| {
            let parts = e
                .file_name()
                .to_str()?
                .split('.')
                .map(|s| s.parse::<u32>())
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            let compiler = e.path().join("x64/rc.exe");
            (parts.len() == 4 && compiler.is_file()).then_some((parts, compiler))
        })
        .max_by_key(|(v, _)| v.clone())
        .expect("Install the Windows SDK or set RC")
        .1
}

// An original rounded teal tile and check, supersampled into 32-bit DIBs.
fn sample(x: f64, y: f64) -> [u32; 4] {
    let d = |a: f64, b: f64| a * a + b * b;
    if d((x.abs() - 0.54).max(0.), (y.abs() - 0.54).max(0.)) > 0.40 * 0.40 {
        return [0; 4];
    }
    let inside = |a: f64, b: f64, u: f64, v: f64| {
        let t = (((x - a) * u + (y - b) * v) / d(u, v)).clamp(0., 1.);
        d(x - a - t * u, y - b - t * v) < 0.0144
    };
    if inside(-0.46, 0.01, 0.31, 0.32) || inside(-0.15, 0.33, 0.62, -0.67) {
        [224, 251, 207, 255]
    } else {
        [76, 95, 6, 255]
    }
}
fn icon() -> Vec<u8> {
    let sizes = [16u32, 24, 32, 48, 64];
    let mut ico = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut offset = 6 + 16 * sizes.len() as u32;
    let mut images = Vec::new();
    for n in sizes {
        let mut img = Vec::new();
        for v in [40, n, n * 2, 1 | (32 << 16), 0, n * n * 4, 0, 0, 0, 0] {
            img.extend(v.to_le_bytes());
        }
        let stride = 4 * n.div_ceil(32);
        let mut mask = vec![0; (stride * n) as usize];
        for row in 0..n {
            for x in 0..n {
                let mut channels = [0u32; 4];
                for sub in 0..16 {
                    let coord = |n0: u32, s: u32| {
                        2. * (f64::from(4 * n0 + s) + 0.5) / f64::from(n * 4) - 1.
                    };
                    let p = sample(coord(x, sub % 4), coord(n - 1 - row, sub / 4));
                    for (c, v) in channels.iter_mut().zip(p) {
                        *c += v;
                    }
                }
                if channels[3] == 0 {
                    mask[(row * stride + x / 8) as usize] |= 0x80 >> (x % 8);
                }
                img.extend(channels.map(|v| ((v + 8) / 16) as u8));
            }
        }
        img.extend(mask);
        ico.extend([n as u8, n as u8, 0, 0, 1, 0, 32, 0]);
        ico.extend((img.len() as u32).to_le_bytes());
        ico.extend(offset.to_le_bytes());
        offset += img.len() as u32;
        images.extend(img);
    }
    ico.extend(images);
    ico
}

fn main() {
    println!("cargo:rerun-if-changed=resources/matchcheck.manifest");
    println!("cargo:rerun-if-changed=resources/choose.rc");
    println!("cargo:rerun-if-changed=resources/activision-2021.sha256");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RC");
    if env::var("TARGET").as_deref() != Ok("x86_64-pc-windows-msvc") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let version = env!("CARGO_PKG_VERSION");
    let numeric = version.replace('.', ",");
    let label = if env::var_os("CARGO_FEATURE_UI_HARNESS").is_some() {
        "DEMO - NO PC CHECK"
    } else {
        "INTERNAL TEST ONLY"
    };
    let manifest = include_str!("resources/matchcheck.manifest");
    assert!(manifest.contains(&format!("version=\"{version}.0\"")));
    fs::write(out.join("matchcheck.manifest"), manifest).unwrap();
    fs::write(out.join("matchcheck.ico"), icon()).unwrap();
    fs::write(out.join("choose.rc"), include_bytes!("resources/choose.rc")).unwrap();
    fs::write(
        out.join("app.rc"),
        format!(
            r#"
LANGUAGE 9,1
1 24 "matchcheck.manifest"
1 ICON "matchcheck.ico"
#include "choose.rc"
1 VERSIONINFO
 FILEVERSION {numeric},0
 PRODUCTVERSION {numeric},0
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x2L
 FILEOS 0x40004L
 FILETYPE 0x1L
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904B0"
  BEGIN
   VALUE "ProductName", "MatchCheck\0"
   VALUE "FileDescription", "MatchCheck - {label}\0"
   VALUE "FileVersion", "{version}.0\0"
   VALUE "InternalName", "MatchCheck\0"
   VALUE "OriginalFilename", "MatchCheck.exe\0"
   VALUE "ProductVersion", "{version}.0\0"
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x409, 1200
 END
END
"#
        ),
    )
    .unwrap();
    let compiler = sdk_compiler();
    // The ignored native test can use an inert copy of this build input.
    println!(
        "cargo:rustc-env=MATCHCHECK_SDK_COMPILER={}",
        compiler.display()
    );
    let ok = Command::new(compiler)
        .current_dir(&out)
        .args(["/nologo", "/fo", "app.res", "app.rc"])
        .status()
        .expect("Run Windows SDK compiler");
    assert!(ok.success(), "Windows resource compile failed");
    println!(
        "cargo:rustc-link-arg-bin=matchcheck={}",
        out.join("app.res").display()
    );
    println!("cargo:rustc-link-arg-bin=matchcheck=/MANIFEST:NO");
    println!("cargo:rustc-link-arg-bin=matchcheck=/Brepro");
}
