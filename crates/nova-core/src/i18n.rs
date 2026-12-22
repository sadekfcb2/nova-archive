use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    En,
    Ar,
}

impl Language {
    pub fn is_rtl(&self) -> bool {
        matches!(self, Self::Ar)
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ar => "ar",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Ar => "العربية",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKey {
    AppTitle,
    NavHome,
    NavArchives,
    NavExtraction,
    NavCompression,
    NavTaskQueue,
    NavIntegrityReports,
    NavSettings,
    NavAbout,
    ActionOpenArchive,
    ActionExtractAll,
    ActionExtractSelected,
    ActionExtractHere,
    ActionTestArchive,
    ActionCreateArchive,
    ActionPause,
    ActionResume,
    ActionCancel,
    ActionRetry,
    ActionClearHistory,
    ActionExportLogs,
    StatusReady,
    StatusWorking,
    StatusVerified,
    StatusCorrupted,
    StatusCancelled,
    ErrIntegrityTitle,
    ErrIntegrityExplain,
    ErrIntegrityAction,
    ErrPasswordTitle,
    ErrPasswordExplain,
    ErrPasswordAction,
    ErrUnsupportedEncryptionTitle,
    ErrUnsupportedEncryptionExplain,
    ErrUnsupportedEncryptionAction,
    ErrDamagedArchiveTitle,
    ErrDamagedArchiveExplain,
    ErrDamagedArchiveAction,
    ErrMissingVolumeTitle,
    ErrMissingVolumeExplain,
    ErrMissingVolumeAction,
    ErrDiskSpaceTitle,
    ErrDiskSpaceExplain,
    ErrDiskSpaceAction,
    ErrPermissionTitle,
    ErrPermissionExplain,
    ErrPermissionAction,
    ErrSecurityTitle,
    ErrSecurityExplain,
    ErrSecurityAction,
    ErrCancelledTitle,
    ErrCancelledExplain,
    ErrCancelledAction,
    ErrSolidDepTitle,
    ErrSolidDepExplain,
    ErrSolidDepAction,
    ErrGenericTitle,
    ErrGenericExplain,
    ErrGenericAction,
}

pub fn tr(lang: Language, key: TextKey) -> &'static str {
    match (lang, key) {
        // English
        (Language::En, TextKey::AppTitle) => "NOVA Archive",
        (Language::En, TextKey::NavHome) => "Home",
        (Language::En, TextKey::NavArchives) => "Archives",
        (Language::En, TextKey::NavExtraction) => "Extraction",
        (Language::En, TextKey::NavCompression) => "Compression",
        (Language::En, TextKey::NavTaskQueue) => "Task Queue",
        (Language::En, TextKey::NavIntegrityReports) => "Integrity Reports",
        (Language::En, TextKey::NavSettings) => "Settings",
        (Language::En, TextKey::NavAbout) => "About NOVA",
        (Language::En, TextKey::ActionOpenArchive) => "Open Archive",
        (Language::En, TextKey::ActionExtractAll) => "Extract All",
        (Language::En, TextKey::ActionExtractSelected) => "Extract Selected",
        (Language::En, TextKey::ActionExtractHere) => "Extract Here",
        (Language::En, TextKey::ActionTestArchive) => "Test Archive",
        (Language::En, TextKey::ActionCreateArchive) => "Create Archive",
        (Language::En, TextKey::ActionPause) => "Pause",
        (Language::En, TextKey::ActionResume) => "Resume",
        (Language::En, TextKey::ActionCancel) => "Cancel",
        (Language::En, TextKey::ActionRetry) => "Retry",
        (Language::En, TextKey::ActionClearHistory) => "Clear History",
        (Language::En, TextKey::ActionExportLogs) => "Export Logs",
        (Language::En, TextKey::StatusReady) => "Ready",
        (Language::En, TextKey::StatusWorking) => "Working",
        (Language::En, TextKey::StatusVerified) => "Verified",
        (Language::En, TextKey::StatusCorrupted) => "Corrupted",
        (Language::En, TextKey::StatusCancelled) => "Cancelled",

        (Language::En, TextKey::ErrIntegrityTitle) => "Integrity verification failed",
        (Language::En, TextKey::ErrIntegrityExplain) => {
            "The extracted file does not match the checksum stored in the archive. The output may be incomplete or corrupted."
        }
        (Language::En, TextKey::ErrIntegrityAction) => {
            "Inspect the integrity report, skip this entry, or obtain an undamaged copy of the archive."
        }
        (Language::En, TextKey::ErrPasswordTitle) => "Incorrect or missing password",
        (Language::En, TextKey::ErrPasswordExplain) => {
            "The archive or file is encrypted and could not be decrypted with the supplied password."
        }
        (Language::En, TextKey::ErrPasswordAction) => {
            "Re-enter the correct password and retry the operation."
        }
        (Language::En, TextKey::ErrUnsupportedEncryptionTitle) => "Unsupported encryption method",
        (Language::En, TextKey::ErrUnsupportedEncryptionExplain) => {
            "This archive uses an encryption scheme that is not supported by the current engine."
        }
        (Language::En, TextKey::ErrUnsupportedEncryptionAction) => {
            "Check the format capability matrix or re-encrypt using AES-256."
        }
        (Language::En, TextKey::ErrDamagedArchiveTitle) => "Damaged or truncated archive",
        (Language::En, TextKey::ErrDamagedArchiveExplain) => {
            "The archive ended unexpectedly or its internal headers are damaged."
        }
        (Language::En, TextKey::ErrDamagedArchiveAction) => {
            "Re-download the archive or attempt partial recovery of independent entries."
        }
        (Language::En, TextKey::ErrMissingVolumeTitle) => "Missing archive volume",
        (Language::En, TextKey::ErrMissingVolumeExplain) => {
            "A required part of this multi-volume archive could not be found."
        }
        (Language::En, TextKey::ErrMissingVolumeAction) => {
            "Place all archive volume parts in the same folder and retry."
        }
        (Language::En, TextKey::ErrDiskSpaceTitle) => "Insufficient disk space",
        (Language::En, TextKey::ErrDiskSpaceExplain) => {
            "There is not enough free space on the destination drive to complete extraction."
        }
        (Language::En, TextKey::ErrDiskSpaceAction) => {
            "Free up space on the target drive or choose another destination folder."
        }
        (Language::En, TextKey::ErrPermissionTitle) => "Access denied",
        (Language::En, TextKey::ErrPermissionExplain) => {
            "Windows denied permission to read the archive or write to the destination folder."
        }
        (Language::En, TextKey::ErrPermissionAction) => {
            "Choose a writable destination folder or verify file permissions."
        }
        (Language::En, TextKey::ErrSecurityTitle) => "Blocked by security policy",
        (Language::En, TextKey::ErrSecurityExplain) => {
            "NOVA Archive blocked this entry to protect your system from unsafe paths, links, or archive bombs."
        }
        (Language::En, TextKey::ErrSecurityAction) => {
            "Review the security report. Do not extract untrusted archives with relaxed limits."
        }
        (Language::En, TextKey::ErrCancelledTitle) => "Operation cancelled",
        (Language::En, TextKey::ErrCancelledExplain) => {
            "The operation was stopped before completion and partial temporary files were cleaned up."
        }
        (Language::En, TextKey::ErrCancelledAction) => "Restart the task whenever you are ready.",
        (Language::En, TextKey::ErrSolidDepTitle) => "Blocked by solid-archive corruption",
        (Language::En, TextKey::ErrSolidDepExplain) => {
            "This file depends on an earlier corrupted file inside the same solid compression block and cannot be recovered."
        }
        (Language::En, TextKey::ErrSolidDepAction) => {
            "Inspect the integrity report; only independent blocks can be recovered."
        }
        (Language::En, TextKey::ErrGenericTitle) => "Archive operation failed",
        (Language::En, TextKey::ErrGenericExplain) => {
            "An error prevented the archive operation from completing cleanly."
        }
        (Language::En, TextKey::ErrGenericAction) => {
            "View technical details or export diagnostic logs for troubleshooting."
        }

        // Arabic
        (Language::Ar, TextKey::AppTitle) => "نوفا للأرشيف",
        (Language::Ar, TextKey::NavHome) => "الرئيسية",
        (Language::Ar, TextKey::NavArchives) => "الأرشيفات",
        (Language::Ar, TextKey::NavExtraction) => "الاستخراج",
        (Language::Ar, TextKey::NavCompression) => "الضغط",
        (Language::Ar, TextKey::NavTaskQueue) => "قائمة المهام",
        (Language::Ar, TextKey::NavIntegrityReports) => "تقارير السلامة",
        (Language::Ar, TextKey::NavSettings) => "الإعدادات",
        (Language::Ar, TextKey::NavAbout) => "حول نوفا",
        (Language::Ar, TextKey::ActionOpenArchive) => "فتح أرشيف",
        (Language::Ar, TextKey::ActionExtractAll) => "استخراج الكل",
        (Language::Ar, TextKey::ActionExtractSelected) => "استخراج المحدد",
        (Language::Ar, TextKey::ActionExtractHere) => "استخراج هنا",
        (Language::Ar, TextKey::ActionTestArchive) => "اختبار الأرشيف",
        (Language::Ar, TextKey::ActionCreateArchive) => "إنشاء أرشيف",
        (Language::Ar, TextKey::ActionPause) => "إيقاف مؤقت",
        (Language::Ar, TextKey::ActionResume) => "استئناف",
        (Language::Ar, TextKey::ActionCancel) => "إلغاء",
        (Language::Ar, TextKey::ActionRetry) => "إعادة المحاولة",
        (Language::Ar, TextKey::ActionClearHistory) => "مسح السجل",
        (Language::Ar, TextKey::ActionExportLogs) => "تصدير السجلات",
        (Language::Ar, TextKey::StatusReady) => "جاهز",
        (Language::Ar, TextKey::StatusWorking) => "قيد التنفيذ",
        (Language::Ar, TextKey::StatusVerified) => "سليم",
        (Language::Ar, TextKey::StatusCorrupted) => "تالف",
        (Language::Ar, TextKey::StatusCancelled) => "ملغى",

        (Language::Ar, TextKey::ErrIntegrityTitle) => "فشل التحقق من السلامة",
        (Language::Ar, TextKey::ErrIntegrityExplain) => {
            "الملف المستخرج لا يطابق قيمة التحقق المخزنة داخل الأرشيف. قد يكون الملف غير مكتمل أو تالفاً."
        }
        (Language::Ar, TextKey::ErrIntegrityAction) => {
            "افحص تقرير السلامة أو تخطَّ هذا الملف أو احصل على نسخة سليمة من الأرشيف."
        }
        (Language::Ar, TextKey::ErrPasswordTitle) => "كلمة المرور غير صحيحة أو مفقودة",
        (Language::Ar, TextKey::ErrPasswordExplain) => {
            "الأرشيف أو الملف مشفر وتعذر فك تشفيره بكلمة المرور المقدمة."
        }
        (Language::Ar, TextKey::ErrPasswordAction) => {
            "أعد إدخال كلمة المرور الصحيحة ثم أعد المحاولة."
        }
        (Language::Ar, TextKey::ErrUnsupportedEncryptionTitle) => "تشفير غير مدعوم",
        (Language::Ar, TextKey::ErrUnsupportedEncryptionExplain) => {
            "يستخدم هذا الأرشيف طريقة تشفير غير مدعومة في المحرك الحالي."
        }
        (Language::Ar, TextKey::ErrUnsupportedEncryptionAction) => {
            "راجع مصفوفة دعم الصيغ أو أعد التشفير باستخدام AES-256."
        }
        (Language::Ar, TextKey::ErrDamagedArchiveTitle) => "أرشيف تالف أو مبتور",
        (Language::Ar, TextKey::ErrDamagedArchiveExplain) => {
            "انتهى الأرشيف بشكل غير متوقع أو تعرضت ترويساته الداخلية للتلف."
        }
        (Language::Ar, TextKey::ErrDamagedArchiveAction) => {
            "أعد تنزيل الأرشيف أو حاول استخراج الملفات المستقلة السليمة."
        }
        (Language::Ar, TextKey::ErrMissingVolumeTitle) => "جزء مفقود من الأرشيف",
        (Language::Ar, TextKey::ErrMissingVolumeExplain) => {
            "تعذر العثور على أحد الأجزاء المطلوبة لهذا الأرشيف متعدد الأجزاء."
        }
        (Language::Ar, TextKey::ErrMissingVolumeAction) => {
            "ضع جميع أجزاء الأرشيف في نفس المجلد ثم أعد المحاولة."
        }
        (Language::Ar, TextKey::ErrDiskSpaceTitle) => "مساحة القرص غير كافية",
        (Language::Ar, TextKey::ErrDiskSpaceExplain) => {
            "لا توجد مساحة حرة كافية على القرص المستهدف لإكمال الاستخراج."
        }
        (Language::Ar, TextKey::ErrDiskSpaceAction) => {
            "حرر مساحة على القرص أو اختر مجلد وجهة آخر."
        }
        (Language::Ar, TextKey::ErrPermissionTitle) => "تم رفض الوصول",
        (Language::Ar, TextKey::ErrPermissionExplain) => {
            "رفض نظام ويندوز الإذن بقراءة الأرشيف أو الكتابة في مجلد الوجهة."
        }
        (Language::Ar, TextKey::ErrPermissionAction) => {
            "اختر مجلداً قابلاً للكتابة أو تحقق من صلاحيات الملفات."
        }
        (Language::Ar, TextKey::ErrSecurityTitle) => "تم الحظر بواسطة سياسة الأمان",
        (Language::Ar, TextKey::ErrSecurityExplain) => {
            "حظر نوفا هذا الملف لحماية جهازك من المسارات الخطيرة أو الروابط أو قنابل الضغط."
        }
        (Language::Ar, TextKey::ErrSecurityAction) => {
            "راجع تقرير الأمان ولا تستخرج أرشيفات غير موثوقة."
        }
        (Language::Ar, TextKey::ErrCancelledTitle) => "تم إلغاء العملية",
        (Language::Ar, TextKey::ErrCancelledExplain) => {
            "تم إيقاف العملية قبل اكتمالها وتنظيف الملفات المؤقتة."
        }
        (Language::Ar, TextKey::ErrCancelledAction) => "يمكنك إعادة تشغيل المهمة في أي وقت.",
        (Language::Ar, TextKey::ErrSolidDepTitle) => "توقف بسبب تلف كتلة مضغوطة صلبة",
        (Language::Ar, TextKey::ErrSolidDepExplain) => {
            "يعتمد هذا الملف على ملف تالف سابق داخل نفس الكتلة الصلبة ولا يمكن استعادته."
        }
        (Language::Ar, TextKey::ErrSolidDepAction) => {
            "افحص تقرير السلامة؛ يمكن استخراج الكتل المستقلة فقط."
        }
        (Language::Ar, TextKey::ErrGenericTitle) => "فشلت عملية الأرشيف",
        (Language::Ar, TextKey::ErrGenericExplain) => {
            "حدث خطأ حال دون إكمال العملية بنجاح."
        }
        (Language::Ar, TextKey::ErrGenericAction) => {
            "اعرض التفاصيل التقنية أو صدّر سجلات التشخيص للمراجعة."
        }
    }
}

/// Format byte counts with clean localized units.
pub fn format_bytes(bytes: u64, lang: Language) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    let (val, unit_en, unit_ar) = if b >= GIB {
        (b / GIB, "GiB", "ج.ب")
    } else if b >= MIB {
        (b / MIB, "MiB", "م.ب")
    } else if b >= KIB {
        (b / KIB, "KiB", "ك.ب")
    } else {
        return match lang {
            Language::En => format!("{bytes} B"),
            Language::Ar => format!("{bytes} بايت"),
        };
    };
    let unit = match lang {
        Language::En => unit_en,
        Language::Ar => unit_ar,
    };
    format!("{val:.2} {unit}")
}

/// Format duration in milliseconds cleanly.
pub fn format_duration_ms(ms: u64, lang: Language) -> String {
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    match lang {
        Language::En => {
            if hours > 0 {
                format!("{hours}h {mins:02}m {secs:02}s")
            } else if mins > 0 {
                format!("{mins}m {secs:02}s")
            } else if total_secs > 0 {
                format!("{}.{:01}s", total_secs, (ms % 1000) / 100)
            } else {
                format!("{ms} ms")
            }
        }
        Language::Ar => {
            if hours > 0 {
                format!("{hours} س {mins:02} د {secs:02} ث")
            } else if mins > 0 {
                format!("{mins} د {secs:02} ث")
            } else if total_secs > 0 {
                format!("{}.{:01} ث", total_secs, (ms % 1000) / 100)
            } else {
                format!("{ms} مللي ث")
            }
        }
    }
}
