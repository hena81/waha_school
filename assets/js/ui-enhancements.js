// ui-enhancements.js
// This script enhances UI across pages:
// - Adds helpful icons to common buttons by their text content
// - Replaces inline text links for edit/delete with icons only
// - Hides edit/delete column headers text

(function () {
  // Ensure Font Awesome is available
  try {
    var hasFA = !!Array.from(document.styleSheets || []).find(function (ss) {
      try { return (ss.href || '').includes('font-awesome') || (ss.ownerNode && /font-awesome/i.test(ss.ownerNode.outerHTML)); } catch(e){ return false; }
    });
    if (!hasFA) {
      var fa = document.createElement('link');
      fa.rel = 'stylesheet';
      fa.href = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css';
      document.head.appendChild(fa);
    }
  } catch (e) {}
  function addLeadingIcon(el, iconClass) {
    if (!el || el.dataset.iconized) return;
    const i = document.createElement('i');
    i.className = iconClass;
    i.style.marginLeft = '8px';
    el.prepend(i);
    el.dataset.iconized = 'true';
  }

  function normalize(text) {
    return (text || '')
      .replace(/\s+/g, '')
      .replace(/[أإآا]/g, 'ا')
      .replace(/[ة]/g, 'ه')
      .replace(/[ى]/g, 'ي')
      .toLowerCase();
  }

  function iconizeCommonButtons() {
    const buttons = Array.from(document.querySelectorAll('button, a.button, a.btn, a[role="button"], a.bg-*, a[class*="bg-"]'));
    buttons.forEach((btn) => {
      const text = normalize(btn.textContent);
      if (!text) return;
      // Create
      if (/(اضافه|اضافة|اضف|جديد)/.test(text)) addLeadingIcon(btn, 'fas fa-plus');
      // Save
      if (/(حفظ|تاكيد|ارسال)/.test(text)) addLeadingIcon(btn, 'fas fa-save');
      // Upload / Import
      if (/(رفع|تحميل|استيراد|ملف|اكسل)/.test(text)) addLeadingIcon(btn, 'fas fa-upload');
      // Download / Export
      if (/(تنزيل|تحميل|تصدير|pdf|excel)/.test(text)) addLeadingIcon(btn, 'fas fa-download');
      // Delete
      if (/(حذف|مسح|ازاله|إزالة)/.test(text)) addLeadingIcon(btn, 'fas fa-trash');
      // Edit
      if (/(تعديل|تحرير)/.test(text)) addLeadingIcon(btn, 'fas fa-edit');
      // Print
      if (/(طباعة|اطبع|تقارير)/.test(text)) addLeadingIcon(btn, 'fas fa-print');
    });
  }

  function replaceEditDeleteLinks() {
    // Replace links whose text is تعديل/حذف with icon-only
    const links = Array.from(document.querySelectorAll('a, button'));
    links.forEach((el) => {
      const text = normalize(el.textContent);
      if (/^تعديل$/.test(text) || /تعديل/.test(text)) {
        el.innerHTML = '<i class="fas fa-edit" aria-label="تعديل" title="تعديل"></i>';
      } else if (/^حذف$/.test(text) || /حذف/.test(text)) {
        el.innerHTML = '<i class="fas fa-trash" aria-label="حذف" title="حذف"></i>';
      }
    });

    // Also hide table headers that literally say تعديل/حذف
    const ths = document.querySelectorAll('th');
    ths.forEach((th) => {
      const text = normalize(th.textContent);
      if (text === 'تعديل' || text === 'حذف') {
        th.textContent = '';
        th.setAttribute('aria-label', text);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    try {
      iconizeCommonButtons();
      replaceEditDeleteLinks();
    } catch (e) {
      // Silent fail
      console.warn('ui-enhancements failed:', e);
    }
  });
})();


