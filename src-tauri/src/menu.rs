//! The macOS menu bar: app, Edit, Go and Window menus in the UI language.
//! Custom items emit a "menu" event with their id; the frontend acts on it
//! (src/js/main.js). Other platforms keep the window chrome-free and use the
//! in-app shortcuts instead.

use tauri::menu::{AboutMetadata, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::{App, Emitter};

/// (id, English, Turkish, accelerator) for the Go menu; ids are what the
/// frontend receives.
const GO: &[(&str, &str, &str, &str)] = &[
    ("home", "Home", "Ana sayfa", "CmdOrCtrl+1"),
    ("browse", "Browse", "Göz at", "CmdOrCtrl+2"),
    ("products", "Products & versions", "Ürünler ve sürümler", "CmdOrCtrl+3"),
    ("stacks", "Projects", "Projelerim", "CmdOrCtrl+4"),
    ("learn", "Learn", "Öğren", "CmdOrCtrl+5"),
    ("library", "Library", "Kütüphane", "CmdOrCtrl+6"),
];

fn pick<'a>(tr: bool, en: &'a str, tr_text: &'a str) -> &'a str {
    if tr { tr_text } else { en }
}

pub fn install(app: &App, lang: &str) -> tauri::Result<()> {
    let tr = lang == "tr";
    let item = |id: &str, en: &str, tr_text: &str, accel: &str| {
        MenuItemBuilder::with_id(id, pick(tr, en, tr_text)).accelerator(accel).build(app)
    };

    let about = AboutMetadata {
        name: Some("Gedik".into()),
        version: Some(env!("CARGO_PKG_VERSION").into()),
        copyright: Some("© 2026 zencefilefendi · based on CVEDeck by HACKER2025998 (MIT)".into()),
        ..Default::default()
    };
    let app_menu = SubmenuBuilder::new(app, "Gedik")
        .about_with_text(pick(tr, "About Gedik", "Gedik Hakkında"), Some(about))
        .separator()
        .item(&item("settings", "Settings…", "Ayarlar…", "CmdOrCtrl+,")?)
        .item(&item("sync", "Sync Now", "Şimdi Eşitle", "CmdOrCtrl+R")?)
        .separator()
        .services_with_text(pick(tr, "Services", "Servisler"))
        .separator()
        .hide_with_text(pick(tr, "Hide Gedik", "Gedik'i Gizle"))
        .hide_others_with_text(pick(tr, "Hide Others", "Diğerlerini Gizle"))
        .show_all_with_text(pick(tr, "Show All", "Tümünü Göster"))
        .separator()
        .quit_with_text(pick(tr, "Quit Gedik", "Gedik'ten Çık"))
        .build()?;

    let edit = SubmenuBuilder::new(app, pick(tr, "Edit", "Düzen"))
        .undo_with_text(pick(tr, "Undo", "Geri Al"))
        .redo_with_text(pick(tr, "Redo", "Yinele"))
        .separator()
        .cut_with_text(pick(tr, "Cut", "Kes"))
        .copy_with_text(pick(tr, "Copy", "Kopyala"))
        .paste_with_text(pick(tr, "Paste", "Yapıştır"))
        .select_all_with_text(pick(tr, "Select All", "Tümünü Seç"))
        .separator()
        .item(&item("search", "Find…", "Bul…", "CmdOrCtrl+F")?)
        .build()?;

    let mut go = SubmenuBuilder::new(app, pick(tr, "Go", "Git"));
    for (id, en, tr_text, accel) in GO {
        go = go.item(&item(id, en, tr_text, accel)?);
    }
    let go = go
        .separator()
        .item(&item("back", "Back", "Geri", "CmdOrCtrl+[")?)
        .item(&item("forward", "Forward", "İleri", "CmdOrCtrl+]")?)
        .separator()
        .item(&item("ask", "Ask Gedik", "Gedik'e Sor", "CmdOrCtrl+J")?)
        .build()?;

    let window = SubmenuBuilder::new(app, pick(tr, "Window", "Pencere"))
        .minimize_with_text(pick(tr, "Minimize", "Küçült"))
        .maximize_with_text(pick(tr, "Zoom", "Yakınlaştır"))
        .fullscreen_with_text(pick(tr, "Enter Full Screen", "Tam Ekrana Geç"))
        .separator()
        .close_window_with_text(pick(tr, "Close Window", "Pencereyi Kapat"))
        .build()?;

    let menu = MenuBuilder::new(app).items(&[&app_menu, &edit, &go, &window]).build()?;
    app.set_menu(menu)?;
    app.on_menu_event(|handle, event| {
        let _ = handle.emit("menu", event.id().0.as_str());
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_menu_ids_are_unique_and_translated() {
        let mut ids: Vec<&str> = GO.iter().map(|g| g.0).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), GO.len());
        assert!(GO.iter().all(|g| !g.1.is_empty() && !g.2.is_empty() && g.3.starts_with("CmdOrCtrl+")));
    }
}
