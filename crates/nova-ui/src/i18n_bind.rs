use crate::{I18n, MainWindow};
use nova_core::Language;
use slint::ComponentHandle;

/// Dynamically update every UI string and RTL/LTR layout direction in Slint's `I18n` global.
pub fn apply_language(window: &MainWindow, lang: Language) {
    let g = window.global::<I18n>();
    g.set_is_rtl(lang.is_rtl());

    match lang {
        Language::En => {
            g.set_app_title("NOVA Archive".into());
            g.set_app_subtitle("Fast Rust Archive Manager".into());
            g.set_nav_explorer("Explorer".into());
            g.set_nav_extraction("Extract".into());
            g.set_nav_compression("Compress".into());
            g.set_nav_queue("Tasks".into());
            g.set_nav_reports("Integrity".into());
            g.set_nav_settings("Settings".into());
            g.set_nav_about("About".into());

            g.set_tb_add("Add".into());
            g.set_tb_extract_to("Extract To".into());
            g.set_tb_extract_here("Extract Here".into());
            g.set_tb_test("Test".into());
            g.set_tb_open("Open".into());
            g.set_tb_repair("Repair".into());
            g.set_tb_select_all("Select All".into());
            g.set_tb_tasks("Tasks".into());
            g.set_tb_reports("Reports".into());
            g.set_tb_settings("Settings".into());

            g.set_sidebar_places("Quick Access & Drives".into());
            g.set_sidebar_recent("Recent Archives".into());
            g.set_sidebar_archive_info("Archive Properties".into());
            g.set_mode_local_badge("LOCAL FOLDER".into());
            g.set_mode_archive_badge("ARCHIVE".into());

            g.set_btn_open_archive("Open Archive".into());
            g.set_btn_extract_all("Extract All".into());
            g.set_btn_extract_selected("Extract Selected".into());
            g.set_btn_extract_here("Extract Here".into());
            g.set_btn_test_archive("Test Integrity".into());
            g.set_btn_repair_rar("Repair RAR".into());
            g.set_btn_create_archive("Create Archive".into());
            g.set_btn_browse("Browse...".into());
            g.set_btn_add_files("Add Files".into());
            g.set_btn_add_folder("Add Folder".into());
            g.set_btn_clear("Clear".into());
            g.set_btn_pause("Pause".into());
            g.set_btn_resume("Resume".into());
            g.set_btn_cancel("Cancel".into());
            g.set_btn_retry("Retry".into());
            g.set_btn_remove("Remove".into());
            g.set_btn_save_settings("Save Settings".into());
            g.set_btn_export_logs("Export Logs".into());
            g.set_btn_export_report("Export JSON".into());

            g.set_col_name("Name".into());
            g.set_col_type("Type".into());
            g.set_col_size("Size".into());
            g.set_col_compressed("Packed".into());
            g.set_col_ratio("Ratio".into());
            g.set_col_modified("Modified".into());
            g.set_col_integrity("CRC / Status".into());
            g.set_placeholder_search("Filter files...".into());
            g.set_placeholder_password("Password".into());
            g.set_browser_drag_hint(
                "Drag any file, folder, or selected items directly to Desktop or Explorer (non-blocking direct stream + CRC verified)"
                    .into(),
            );
            g.set_browser_local_hint(
                "Double-click any archive to browse its contents, or select files/folders and click Add to compress"
                    .into(),
            );

            g.set_lbl_archive_file("Archive File".into());
            g.set_lbl_destination("Destination Folder".into());
            g.set_lbl_extract_mode("Extraction Mode".into());
            g.set_lbl_overwrite("Overwrite Policy".into());
            g.set_lbl_password("Password".into());
            g.set_lbl_atomic("Atomic Same-Volume Writes".into());
            g.set_lbl_continue_err("Continue on Corrupted Entry".into());
            g.set_lbl_sources("Source Files & Folders".into());
            g.set_lbl_output_archive("Output Archive".into());
            g.set_lbl_format("Archive Format".into());
            g.set_lbl_level("Compression Level".into());
            g.set_lbl_method("Compression Method".into());
            g.set_lbl_solid("Solid Archive (7Z)".into());
            g.set_lbl_encrypt("AES-256 Encryption".into());
            g.set_lbl_encrypt_hdr("Encrypt File Names (7Z)".into());
            g.set_lbl_split("Split Volume Size".into());
            g.set_lbl_test_after("Verify Integrity After Creation".into());
            g.set_lbl_allow_overwrite("Allow Overwriting Existing Archive".into());

            g.set_sec_general("General".into());
            g.set_sec_performance("Performance & Memory".into());
            g.set_sec_integrity("Integrity & Verification".into());
            g.set_sec_security("Security Protections".into());
            g.set_sec_appearance("Appearance & Language".into());
            g.set_sec_integration("Windows Integration".into());
            g.set_about_matrix_title("Verified Format Capability Matrix".into());
            g.set_status_ready("Ready".into());
        }
        Language::Ar => {
            g.set_app_title("نوفا للأرشيف".into());
            g.set_app_subtitle("مدير أرشيف احترافي بلغة Rust".into());
            g.set_nav_explorer("المستكشف".into());
            g.set_nav_extraction("استخراج".into());
            g.set_nav_compression("ضغط".into());
            g.set_nav_queue("المهام".into());
            g.set_nav_reports("السلامة".into());
            g.set_nav_settings("الإعدادات".into());
            g.set_nav_about("حول".into());

            g.set_tb_add("إضافة".into());
            g.set_tb_extract_to("استخراج إلى".into());
            g.set_tb_extract_here("استخراج هنا".into());
            g.set_tb_test("فحص".into());
            g.set_tb_open("فتح".into());
            g.set_tb_repair("إصلاح".into());
            g.set_tb_select_all("تحديد الكل".into());
            g.set_tb_tasks("المهام".into());
            g.set_tb_reports("التقارير".into());
            g.set_tb_settings("الإعدادات".into());

            g.set_sidebar_places("الوصول السريع والأقراص".into());
            g.set_sidebar_recent("الأرشيفات الأخيرة".into());
            g.set_sidebar_archive_info("خصائص الأرشيف".into());
            g.set_mode_local_badge("مجلد محلي".into());
            g.set_mode_archive_badge("أرشيف".into());

            g.set_btn_open_archive("فتح أرشيف".into());
            g.set_btn_extract_all("استخراج الكل".into());
            g.set_btn_extract_selected("استخراج المحدد".into());
            g.set_btn_extract_here("استخراج هنا".into());
            g.set_btn_test_archive("فحص السلامة".into());
            g.set_btn_repair_rar("إصلاح RAR".into());
            g.set_btn_create_archive("إنشاء أرشيف".into());
            g.set_btn_browse("استعراض...".into());
            g.set_btn_add_files("إضافة ملفات".into());
            g.set_btn_add_folder("إضافة مجلد".into());
            g.set_btn_clear("مسح".into());
            g.set_btn_pause("إيقاف مؤقت".into());
            g.set_btn_resume("استئناف".into());
            g.set_btn_cancel("إلغاء".into());
            g.set_btn_retry("إعادة".into());
            g.set_btn_remove("إزالة".into());
            g.set_btn_save_settings("حفظ الإعدادات".into());
            g.set_btn_export_logs("تصدير السجلات".into());
            g.set_btn_export_report("تصدير JSON".into());

            g.set_col_name("الاسم".into());
            g.set_col_type("النوع".into());
            g.set_col_size("الحجم".into());
            g.set_col_compressed("المضغوط".into());
            g.set_col_ratio("النسبة".into());
            g.set_col_modified("التعديل".into());
            g.set_col_integrity("CRC / الحالة".into());
            g.set_placeholder_search("تصفية الملفات...".into());
            g.set_placeholder_password("كلمة المرور".into());
            g.set_browser_drag_hint(
                "اسحب أي ملف أو مجلد مباشرة إلى سطح المكتب أو مستكشف ويندوز — بث مباشر غير معطِّل مع تحقق CRC"
                    .into(),
            );
            g.set_browser_local_hint(
                "انقر مرتين على أي أرشيف لفتحه فوراً، أو حدّد ملفات/مجلدات واضغط «إضافة» لضغطها"
                    .into(),
            );

            g.set_lbl_archive_file("ملف الأرشيف".into());
            g.set_lbl_destination("مجلد الوجهة".into());
            g.set_lbl_extract_mode("وضع الاستخراج".into());
            g.set_lbl_overwrite("سياسة الاستبدال".into());
            g.set_lbl_password("كلمة المرور".into());
            g.set_lbl_atomic("كتابة ذرية آمنة على نفس القرص".into());
            g.set_lbl_continue_err("المتابعة عند وجود ملف تالف".into());
            g.set_lbl_sources("الملفات والمجلدات المصدر".into());
            g.set_lbl_output_archive("مسار الأرشيف الناتج".into());
            g.set_lbl_format("صيغة الأرشيف".into());
            g.set_lbl_level("مستوى الضغط".into());
            g.set_lbl_method("خوارزمية الضغط".into());
            g.set_lbl_solid("أرشيف صلب (7Z)".into());
            g.set_lbl_encrypt("تشفير AES-256".into());
            g.set_lbl_encrypt_hdr("تشفير أسماء الملفات (7Z)".into());
            g.set_lbl_split("تقسيم الأرشيف إلى أجزاء".into());
            g.set_lbl_test_after("فحص السلامة بعد الإنشاء".into());
            g.set_lbl_allow_overwrite("السماح باستبدال الأرشيف الموجود".into());

            g.set_sec_general("عام".into());
            g.set_sec_performance("الأداء والذاكرة".into());
            g.set_sec_integrity("السلامة والتحقق".into());
            g.set_sec_security("حمايات الأمان".into());
            g.set_sec_appearance("المظهر واللغة".into());
            g.set_sec_integration("التكامل مع ويندوز".into());
            g.set_about_matrix_title("مصفوفة دعم صيغ الأرشيف الموثّقة".into());
            g.set_status_ready("جاهز".into());
        }
    }
}
