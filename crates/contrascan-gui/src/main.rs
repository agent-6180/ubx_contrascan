// No console window for the desktop app on Windows; the CLI is `contrascan-cli.exe`.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod store;
mod w95;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut screenshot = None;
    let mut view = "findings".to_string();
    let mut scan: Option<String> = None;
    let mut open_report: Option<std::path::PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--screenshot" if i + 1 < args.len() => {
                screenshot = Some(std::path::PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--open-report" if i + 1 < args.len() => {
                open_report = Some(args[i + 1].clone().into());
                i += 1;
            }
            "--scan" if i + 1 < args.len() => {
                scan = Some(args[i + 1].clone());
                i += 1;
            }
            "--view" if i + 1 < args.len() => {
                view = args[i + 1].clone();
                i += 1;
            }
            "--help" | "-h" => {
                println!("ContraScan desktop UI.");
                println!("  --scan <AS64500 | targets>    fill in this scan after the splash (targets: comma separated IP/CIDR/range)");
                println!("  --open-report <report.json>   view a finished report (e.g. from contrascan-cli --out)");
                println!(
                    "  --screenshot <file.png> [--view splash|findings|details|confirm|confirmed|advanced|services|coverage|settings|about|fixplan|changes]"
                );
                println!("  CONTRASCAN_RENDERER=glow|wgpu  force a renderer (default: Direct3D 12 / software on Windows)");
                println!("For headless scanning use the CLI: contrascan-cli --help");
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("UBX ContraScan")
        .with_inner_size([1360.0, 860.0])
        .with_min_inner_size([1100.0, 700.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    // wgpu (Direct3D 12, with the WARP software rasterizer when there is no GPU) works on VMs, RDP and
    // Citrix sessions where Windows only offers OpenGL 1.1; glow (OpenGL) remains as the fallback.
    let order = match std::env::var("CONTRASCAN_RENDERER").as_deref() {
        Ok("glow") => vec![eframe::Renderer::Glow],
        Ok("wgpu") => vec![eframe::Renderer::Wgpu],
        _ if cfg!(windows) => vec![eframe::Renderer::Wgpu, eframe::Renderer::Glow],
        _ => vec![eframe::Renderer::Glow, eframe::Renderer::Wgpu],
    };
    let mut last = Ok(());
    for renderer in order {
        let options = eframe::NativeOptions {
            viewport: viewport.clone(),
            renderer,
            ..Default::default()
        };
        let plan = screenshot.clone().map(|p| app::ScreenshotPlan::new(p, view.clone()));
        let scan = scan.clone();
        let open_report = open_report.clone();
        last = eframe::run_native(
            "UBX ContraScan",
            options,
            Box::new(move |cc| Ok(Box::new(app::App::new(cc, plan, scan, open_report)))),
        );
        match &last {
            Ok(()) => return Ok(()),
            Err(e) => eprintln!("renderer {renderer:?} failed: {e}; trying the next one"),
        }
    }
    last
}
