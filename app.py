from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, send_from_directory, jsonify
from werkzeug.utils import secure_filename
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
import pandas as pd
import io
import re
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

# ملاحظة: تم تحديث جميع استخدامات datetime.now() لاستخدام get_kuwait_time()
# لضمان استخدام التوقيت المحلي للكويت (UTC+3) بدلاً من توقيت السيرفر
import cv2
import json
import bleach
from PIL import Image
import base64
from sqlalchemy import text, inspect, or_
from openpyxl import Workbook
from openpyxl.utils.dataframe import dataframe_to_rows
from openpyxl.worksheet.datavalidation import DataValidation
from functools import wraps

app = Flask(__name__)
app.secret_key = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///school.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

def get_kuwait_time():
    """
    الحصول على التوقيت المحلي للكويت (UTC+3)
    
    هذه الدالة تضمن أن جميع الأوقات في النظام تستخدم التوقيت المحلي للكويت
    بدلاً من توقيت السيرفر (UTC). إذا لم تكن المنطقة الزمنية متاحة،
    يتم إضافة 3 ساعات يدوياً للتوقيت العالمي.
    
    Returns:
        datetime: التوقيت المحلي للكويت
    """
    try:
        # استخدام المنطقة الزمنية للكويت إذا كانت متاحة
        return datetime.now(ZoneInfo("Asia/Kuwait"))
    except:
        # إذا لم تكن المنطقة الزمنية متاحة، نضيف 3 ساعات يدوياً
        return datetime.now() + timedelta(hours=3)

def update_class_statuses(current_date):
    """
    تحديث حالة الفصول بناءً على التاريخ الحالي
    
    Args:
        current_date (date): التاريخ الحالي للتحقق من حالة الفصول
    """
    try:
        # جلب جميع الفصول
        classes = Class.query.all()
        
        for class_record in classes:
            # تحديث حالة الفصل بناءً على التاريخ
            if class_record.class_start_date <= current_date <= class_record.class_end_date:
                if class_record.status != 'active':
                    class_record.status = 'active'
            else:
                if class_record.status != 'notactive':
                    class_record.status = 'notactive'
        
        # حفظ التغييرات في قاعدة البيانات
        db.session.commit()
        
    except Exception as e:
        # في حالة حدوث خطأ، نرجع التغييرات
        db.session.rollback()
        print(f"خطأ في تحديث حالة الفصول: {str(e)}")

def get_student_class_status(student_civil_id, current_date):
    """
    الحصول على حالة الفصل للطالب في تاريخ معين
    
    Args:
        student_civil_id (str): الرقم المدني للطالب
        current_date (date): التاريخ الحالي للتحقق
    
    Returns:
        dict: معلومات حالة الفصل للطالب
    """
    try:
        # البحث عن فصول الطالب النشطة في التاريخ المحدد
        active_classes = Class.query.filter(
            Class.student_civil_id == student_civil_id,
            Class.class_start_date <= current_date,
            Class.class_end_date >= current_date,
            Class.status == 'active'
        ).all()
        
        if active_classes:
            # إذا كان الطالب عليه فصل نشط
            class_info = active_classes[0]  # نأخذ أول فصل نشط
            return {
                'has_active_class': True,
                'status': 'active',
                'class_start_date': class_info.class_start_date.isoformat(),
                'class_end_date': class_info.class_end_date.isoformat(),
                'violation_reason': class_info.violation_reason,
                'class_days': class_info.class_days
            }
        else:
            # إذا لم يكن الطالب عليه فصل نشط
            return {
                'has_active_class': False,
                'status': 'notactive',
                'class_start_date': None,
                'class_end_date': None,
                'violation_reason': None,
                'class_days': 0
            }
            
    except Exception as e:
        print(f"خطأ في الحصول على حالة الفصل للطالب {student_civil_id}: {str(e)}")
        return {
            'has_active_class': False,
            'status': 'notactive',
            'class_start_date': None,
            'class_end_date': None,
            'violation_reason': None,
            'class_days': 0
        }

def get_student_summons_status(student_civil_id):
    """
    الحصول على حالة الاستدعاء للطالب
    
    Args:
        student_civil_id (str): الرقم المدني للطالب
    
    Returns:
        dict: معلومات حالة الاستدعاء للطالب
    """
    try:
        # البحث عن استدعاءات الطالب المعلقة
        pending_summons = Summons.query.filter(
            Summons.student_civil_id == student_civil_id,
            Summons.status == 'pending'
        ).all()
        
        if pending_summons:
            # إذا كان الطالب عليه استدعاء معلق
            summons_info = pending_summons[0]  # نأخذ أول استدعاء معلق
            return {
                'has_pending_summons': True,
                'status': 'pending',
                'summons_date': summons_info.summons_date.isoformat(),
                'reason': summons_info.reason,
                'subject': summons_info.subject,
                'teacher_name': summons_info.teacher_name
            }
        else:
            # إذا لم يكن الطالب عليه استدعاء معلق
            return {
                'has_pending_summons': False,
                'status': 'none',
                'summons_date': None,
                'reason': None,
                'subject': None,
                'teacher_name': None
            }
            
    except Exception as e:
        print(f"خطأ في الحصول على حالة الاستدعاء للطالب {student_civil_id}: {str(e)}")
        return {
            'has_pending_summons': False,
            'status': 'none',
            'summons_date': None,
            'reason': None,
            'subject': None,
            'teacher_name': None
        }

def calculate_class_end_date(start_date, class_days):
    """
    حساب تاريخ نهاية الفصل مع استبعاد أيام الجمعة والسبت
    
    Args:
        start_date (date): تاريخ بداية الفصل
        class_days (int): عدد أيام الفصل المطلوبة
    
    Returns:
        date: تاريخ نهاية الفصل
    """
    current_date = start_date
    days_added = 0
    
    while days_added < class_days:
        # استبعاد الجمعة (4) والسبت (5)
        if current_date.weekday() not in [4, 5]:  # 0=الاثنين, 1=الثلاثاء, 2=الأربعاء, 3=الخميس, 4=الجمعة, 5=السبت, 6=الأحد
            days_added += 1
        
        # إضافة يوم واحد فقط إذا لم نصل للعدد المطلوب
        if days_added < class_days:
            current_date += timedelta(days=1)
    
    return current_date

def get_next_working_day(date):
    """
    الحصول على أول يوم عمل بعد التاريخ المحدد (استبعاد الجمعة والسبت)
    
    Args:
        date (date): التاريخ المحدد
    
    Returns:
        date: أول يوم عمل
    """
    next_day = date + timedelta(days=1)
    while next_day.weekday() in [4, 5]:  # الجمعة والسبت
        next_day += timedelta(days=1)
    return next_day

def update_all_classes_status():
    """
    تحديث حالة جميع الفصول بناءً على التاريخ الحالي
    """
    try:
        classes = Class.query.all()
        updated_count = 0
        
        for class_item in classes:
            old_status = class_item.status
            new_status = class_item.update_status()
            
            if old_status != new_status:
                updated_count += 1
        
        if updated_count > 0:
            db.session.commit()
            print(f"تم تحديث حالة {updated_count} فصل")
        
        return updated_count
    except Exception as e:
        print(f"خطأ في تحديث حالة الفصول: {str(e)}")
        return 0

def login_required(f):
    """مزخرف للتحقق من تسجيل الدخول"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'civil_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """مزخرف للتحقق من صلاحيات المدير"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'civil_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') not in ['مدير', 'مشرف', 'مشرف محتوى']:
            flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
            return redirect(url_for('admin_dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def get_system_setting(key, default_value="0"):
    """الحصول على إعداد النظام مع القيمة الافتراضية"""
    try:
        setting = SystemSettings.query.filter_by(setting_key=key).first()
        return setting.setting_value if setting else default_value
    except:
        return default_value

def set_system_setting(key, value, description=None):
    """تعيين إعداد النظام"""
    try:
        setting = SystemSettings.query.filter_by(setting_key=key).first()
        if setting:
            setting.setting_value = value
            if description:
                setting.description = description
        else:
            setting = SystemSettings(setting_key=key, setting_value=value, description=description)
            db.session.add(setting)
        db.session.commit()
        return True
    except:
        db.session.rollback()
        return False

def get_school_settings():
    """الحصول على إعدادات المدرسة"""
    try:
        settings = SchoolSettings.query.first()
        if not settings:
            # إنشاء إعدادات افتراضية إذا لم تكن موجودة
            settings = SchoolSettings(
                school_name="اسم المدرسة",
                school_address="عنوان المدرسة",
                school_phone="",
                school_email="",
                school_vision="رؤية المدرسة",
                school_mission="رسالة المدرسة",
                school_values="",
                google_maps_url="",
                youtube_url="",
                instagram_url="",
                telegram_url="",
                snapchat_url="",
                whatsapp_url="",
                academic_year="2024-2025",
                academic_semester="الفصل الدراسي الأول",
                school_region="",
                supported_by=""
            )
            db.session.add(settings)
            db.session.commit()
        return settings
    except Exception as e:
        print(f"خطأ في get_school_settings: {e}")
        # إرجاع إعدادات افتراضية في حالة الخطأ
        return SchoolSettings(
            school_name="اسم المدرسة",
            school_address="عنوان المدرسة",
            school_phone="",
            school_email="",
            school_vision="رؤية المدرسة",
            school_mission="رسالة المدرسة",
            school_values="",
            google_maps_url="",
            youtube_url="",
            instagram_url="",
            telegram_url="",
            snapchat_url="",
            whatsapp_url="",
            academic_year="2024-2025",
            academic_semester="الفصل الدراسي الأول",
            school_region="",
            supported_by=""
        )

def log_activity(operation_type, table_name, record_id=None, old_data=None, new_data=None, description=None):
    """
    تسجيل نشاط في جدول سجل العمليات
    
    Args:
        operation_type (str): نوع العملية (إضافة، تعديل، حذف)
        table_name (str): اسم الجدول
        record_id (str): معرف السجل
        old_data (dict): البيانات القديمة (للعمليات من نوع تعديل)
        new_data (dict): البيانات الجديدة
        description (str): وصف العملية
    """
    try:
        # الحصول على بيانات المستخدم من الجلسة
        user_civil_id = session.get('civil_id')
        user_name = session.get('name')
        user_subject = session.get('subject')
        user_job_title = session.get('job_title')
        
        # الحصول على معلومات الطلب
        ip_address = request.remote_addr if request else None
        user_agent = request.headers.get('User-Agent') if request else None
        
        # تحويل البيانات إلى JSON
        old_data_json = json.dumps(old_data, ensure_ascii=False) if old_data else None
        new_data_json = json.dumps(new_data, ensure_ascii=False) if new_data else None
        
        # إنشاء سجل النشاط
        activity_log = ActivityLog(
            operation_type=operation_type,
            table_name=table_name,
            record_id=str(record_id) if record_id else None,
            user_civil_id=user_civil_id,
            user_name=user_name,
            user_subject=user_subject,
            user_job_title=user_job_title,
            old_data=old_data_json,
            new_data=new_data_json,
            description=description,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        db.session.add(activity_log)
        db.session.commit()
        
    except Exception as e:
        # في حالة حدوث خطأ، لا نريد أن يؤثر على العملية الرئيسية
        print(f"Error logging activity: {e}")
        db.session.rollback()

def create_student_notification(student_civil_id, notification_type, title, message):
    """إنشاء تنبيه للطالب"""
    try:
        # البحث عن الطالب
        student = Student.query.filter_by(civil_id=student_civil_id).first()
        if not student:
            return False
            
        # إنشاء التنبيه
        notification = StudentNotification(
            student_civil_id=student_civil_id,
            student_name=student.name,
            notification_type=notification_type,
            title=title,
            message=message
        )
        
        db.session.add(notification)
        db.session.commit()
        return True
        
    except Exception as e:
        print(f"خطأ في إنشاء تنبيه الطالب: {str(e)}")
        db.session.rollback()
        return False

def get_user_data_from_session():
    """الحصول على بيانات المستخدم من الجلسة"""
    return {
        'civil_id': session.get('civil_id'),
        'name': session.get('name'),
        'subject': session.get('subject'),
        'job_title': session.get('job_title'),
        'role': session.get('role')
    }

def clean_html_content(html_content):
    """تنظيف محتوى HTML لمنع XSS"""
    allowed_tags = [
        'p', 'br', 'strong', 'b', 'em', 'i', 'u', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
        'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'a', 'img', 'div', 'span',
        'table', 'thead', 'tbody', 'tr', 'td', 'th', 'hr'
    ]
    allowed_attributes = {
        'a': ['href', 'title', 'target'],
        'img': ['src', 'alt', 'title', 'width', 'height', 'style'],
        'div': ['class', 'style'],
        'span': ['class', 'style'],
        'p': ['class', 'style'],
        'table': ['class', 'style'],
        'tr': ['class', 'style'],
        'td': ['class', 'style'],
        'th': ['class', 'style']
    }
    return bleach.clean(html_content, tags=allowed_tags, attributes=allowed_attributes, strip=True)

def compress_image(image_path, max_size=(800, 600), quality=85):
    """ضغط الصورة مع الحفاظ على النسبة"""
    try:
        with Image.open(image_path) as img:
            # تحويل إلى RGB إذا كانت الصورة في وضع آخر
            if img.mode in ('RGBA', 'LA', 'P'):
                img = img.convert('RGB')
            
            # تغيير الحجم مع الحفاظ على النسبة
            img.thumbnail(max_size, Image.Resampling.LANCZOS)
            
            # حفظ الصورة المضغوطة
            img.save(image_path, 'JPEG', quality=quality, optimize=True)
            return True
    except Exception as e:
        print(f"خطأ في ضغط الصورة: {e}")
        return False

def save_uploaded_image(file, folder='news'):
    """حفظ الصورة المرفوعة مع الضغط"""
    try:
        if file and file.filename:
            # إنشاء مجلد الصور إذا لم يكن موجوداً
            images_dir = os.path.join('assets', 'images', folder)
            os.makedirs(images_dir, exist_ok=True)
            
            # إنشاء اسم فريد للملف
            filename = get_kuwait_time().strftime('%Y%m%d%H%M%S_') + secure_filename(file.filename)
            file_path = os.path.join(images_dir, filename)
            
            # حفظ الملف
            file.save(file_path)
            
            # ضغط الصورة
            compress_image(file_path)
            
            return filename
    except Exception as e:
        print(f"خطأ في حفظ الصورة: {e}")
        return None

class User(db.Model):
    civil_id = db.Column(db.String(20), primary_key=True)  # الرقم المدني
    name = db.Column(db.String(100), nullable=False)      # الاسم
    subject = db.Column(db.String(100), nullable=True)    # المادة
    password = db.Column(db.String(200), nullable=False)  # كلمة المرور (مشفر)
    role = db.Column(db.String(20), nullable=False)       # الصلاحية (مشرف/عادي)
    job_title = db.Column(db.String(50), nullable=True)   # المسمى الوظيفي الجديد

class Seat(db.Model):
    civil_id = db.Column(db.String(20), primary_key=True)  # الرقم المدني
    name = db.Column(db.String(100), nullable=False)      # الاسم
    seat_number = db.Column(db.String(20), nullable=False) # رقم الجلوس
    main_committee = db.Column(db.String(20), nullable=False) # اللجنة الرئيسية
    sub_committee = db.Column(db.String(20), nullable=False)  # اللجنة الفرعية
    location = db.Column(db.String(100), nullable=True)   # موقع اللجنة

class News(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    details = db.Column(db.Text, nullable=False)
    image = db.Column(db.String(200), nullable=True)
    date = db.Column(db.String(20), nullable=False)

class Observer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    civil_id = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    subject = db.Column(db.String(100), nullable=False)
    assignment = db.Column(db.String(50), nullable=False)
    main_committee = db.Column(db.String(20), nullable=False)
    sub_committee = db.Column(db.String(20), nullable=False)
    location = db.Column(db.String(100), nullable=False)
    day = db.Column(db.String(20), nullable=False)
    date = db.Column(db.String(20), nullable=False)

class Student(db.Model):
    civil_id = db.Column(db.String(20), primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    password = db.Column(db.String(100), nullable=False)

class SpecialCase(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(20), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    status = db.Column(db.Text, nullable=False)
    action = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    created_by = db.Column(db.String(20), nullable=False)

class Subject(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    stage = db.Column(db.String(20), nullable=False)
    subject = db.Column(db.String(100), nullable=False)

class EducationalMaterial(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    stage = db.Column(db.String(20), nullable=False)
    semester = db.Column(db.String(20), nullable=True)  # الفصل الدراسي (الأول، الثاني)
    subject = db.Column(db.String(100), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    material_type = db.Column(db.String(20), nullable=False)  # PDF أو فيديو
    file_path = db.Column(db.String(500), nullable=True)      # مسار الملف (للـ PDF)
    video_url = db.Column(db.String(500), nullable=True)      # رابط الفيديو
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)

class SchoolActivity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)          # اسم النشاط
    description = db.Column(db.Text, nullable=False)          # وصف مختصر
    activity_date = db.Column(db.Date, nullable=False)        # تاريخ النشاط
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    # إزالة الحقول القديمة للوسائط الفردية
    # media_type = db.Column(db.String(20), nullable=False)     # صورة أو فيديو
    # file_path = db.Column(db.String(500), nullable=False)     # مسار الملف
    # file_name = db.Column(db.String(200), nullable=False)     # اسم الملف الأصلي
    # thumbnail_path = db.Column(db.String(500), nullable=True) # مسار الصورة المصغرة للفيديو
    
    # العلاقة مع الوسائط المتعددة
    media = db.relationship('ActivityMedia', backref='activity', lazy=True, cascade='all, delete-orphan')

class ActivityMedia(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    activity_id = db.Column(db.Integer, db.ForeignKey('school_activity.id'), nullable=False)
    media_type = db.Column(db.String(20), nullable=False)     # صورة أو فيديو
    file_path = db.Column(db.String(500), nullable=False)     # مسار الملف
    file_name = db.Column(db.String(200), nullable=False)     # اسم الملف الأصلي
    thumbnail_path = db.Column(db.String(500), nullable=True) # مسار الصورة المصغرة للفيديو
    is_primary = db.Column(db.Boolean, default=False)         # هل هي الصورة الرئيسية
    display_order = db.Column(db.Integer, default=0)          # ترتيب العرض
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)

class CalendarEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)         # عنوان الحدث
    event_type = db.Column(db.String(20), nullable=False)     # نوع الحدث (exam, activity, holiday, meeting)
    start_date = db.Column(db.Date, nullable=False)           # تاريخ البداية
    end_date = db.Column(db.Date, nullable=False)             # تاريخ النهاية
    event_time = db.Column(db.String(10), nullable=True)      # وقت الحدث
    location = db.Column(db.String(200), nullable=True)       # موقع الحدث
    description = db.Column(db.Text, nullable=True)           # وصف الحدث
    grade = db.Column(db.String(20), nullable=True)           # الصف (10، 11 أدبي، 11 علمي، 12 أدبي، 12 علمي)
    section = db.Column(db.String(10), nullable=True)         # الشعبة (1-15)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Inquiry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    student_grade = db.Column(db.String(20), nullable=False)
    student_section = db.Column(db.String(10), nullable=False)  # شعبة الطالب
    user_type = db.Column(db.String(20), nullable=False)
    message_type = db.Column(db.String(20), nullable=False)  # استفسار، شكوى، مقترح
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='قيد المراجعة')
    response = db.Column(db.Text, nullable=True)
    is_read = db.Column(db.Boolean, default=False)  # هل تم قراءة الرد
    submission_date = db.Column(db.DateTime, default=datetime.utcnow)
    last_updated = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class SystemSettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    setting_key = db.Column(db.String(100), unique=True, nullable=False)
    setting_value = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text, nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class SchoolSettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    school_logo = db.Column(db.String(255), nullable=True)
    school_name = db.Column(db.String(200), nullable=False)
    school_address = db.Column(db.Text, nullable=True)
    school_phone = db.Column(db.String(50), nullable=True)
    school_email = db.Column(db.String(100), nullable=True)
    school_vision = db.Column(db.Text, nullable=True)
    school_mission = db.Column(db.Text, nullable=True)
    school_values = db.Column(db.Text, nullable=True)
    google_maps_url = db.Column(db.String(500), nullable=True)
    youtube_url = db.Column(db.String(500), nullable=True)
    instagram_url = db.Column(db.String(500), nullable=True)
    telegram_url = db.Column(db.String(500), nullable=True)
    snapchat_url = db.Column(db.String(500), nullable=True)
    whatsapp_url = db.Column(db.String(500), nullable=True)
    academic_year = db.Column(db.String(50), nullable=True)
    academic_semester = db.Column(db.String(50), nullable=True)
    school_region = db.Column(db.String(100), nullable=True)
    supported_by = db.Column(db.String(200), nullable=True)
    observer_time = db.Column(db.String(50), nullable=True)  # وقت الملاحظة (مثال: 8:00 صباحاً)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    operation_type = db.Column(db.String(20), nullable=False)  # إضافة، تعديل، حذف
    table_name = db.Column(db.String(50), nullable=False)      # اسم الجدول (users, seats, observers, etc.)
    record_id = db.Column(db.String(50), nullable=True)        # معرف السجل (civil_id أو id)
    
    # بيانات المستخدم الذي قام بالعملية
    user_civil_id = db.Column(db.String(20), nullable=True)    # الرقم المدني للمستخدم
    user_name = db.Column(db.String(100), nullable=True)       # اسم المستخدم
    user_subject = db.Column(db.String(100), nullable=True)    # مادة المستخدم
    user_job_title = db.Column(db.String(50), nullable=True)   # المسمى الوظيفي
    
    # البيانات قبل التعديل (للعمليات من نوع تعديل)
    old_data = db.Column(db.Text, nullable=True)              # البيانات القديمة (JSON)
    
    # البيانات بعد التعديل أو البيانات الجديدة
    new_data = db.Column(db.Text, nullable=True)              # البيانات الجديدة (JSON)
    
    # تفاصيل إضافية
    description = db.Column(db.Text, nullable=True)           # وصف العملية
    ip_address = db.Column(db.String(45), nullable=True)      # عنوان IP
    user_agent = db.Column(db.Text, nullable=True)           # User Agent
    
    # التواريخ
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class StarStudent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_name = db.Column(db.String(100), nullable=False)
    grade_class = db.Column(db.String(100), nullable=False)
    achievement_type = db.Column(db.String(50), nullable=False)
    achievement_description = db.Column(db.Text, nullable=False)
    achievement_date = db.Column(db.Date, nullable=False)
    student_photo = db.Column(db.String(255), nullable=True)
    certificate_photo = db.Column(db.String(255), nullable=True)
    display_duration = db.Column(db.String(20), nullable=False, default='month')
    status = db.Column(db.String(20), nullable=False, default='pending')
    likes = db.Column(db.Integer, nullable=False, default=0)
    created_by = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def is_visible_now(self):
        if self.display_duration == 'permanent':
            return True
        base_date = self.achievement_date or (self.created_at.date() if self.created_at else get_kuwait_time().date())
        delta_days = 7 if self.display_duration == 'week' else 30
        return (get_kuwait_time().date() - base_date).days <= delta_days

# ======================== انتخابات مجلس الطلبة ========================
class StudentCouncilElection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False, default='انتخابات مجلس الطلبة')
    start_date = db.Column(db.DateTime, nullable=True)
    end_date = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False, default='inactive')  # active, inactive, paused
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def is_open(self) -> bool:
        now = get_kuwait_time()
        if self.status != 'active':
            return False
        
        # تحويل التواريخ من قاعدة البيانات إلى timezone-aware
        start_date = self.start_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.start_date else None
        end_date = self.end_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.end_date else None
        
        if start_date and now < start_date:
            return False
        if end_date and now > end_date:
            return False
        return True


class StudentCouncilCandidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey('student_council_election.id'), nullable=False)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    photo = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    election = db.relationship('StudentCouncilElection', backref='candidates')
    student = db.relationship('Student', backref='council_candidates')

    @property
    def votes_count(self) -> int:
        return StudentCouncilVote.query.filter_by(candidate_id=self.id).count()


class StudentCouncilVote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey('student_council_election.id'), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('student_council_candidate.id'), nullable=False)
    voter_civil_id = db.Column(db.String(20), nullable=False)
    voter_name = db.Column(db.String(100), nullable=False)
    voter_grade = db.Column(db.String(20), nullable=False)
    voter_section = db.Column(db.String(10), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    __table_args__ = (
        db.UniqueConstraint('election_id', 'voter_civil_id', name='uq_sc_vote_election_voter'),
    )

    election = db.relationship('StudentCouncilElection', backref='votes')
    candidate = db.relationship('StudentCouncilCandidate', backref='votes')


def get_or_create_current_election() -> 'StudentCouncilElection':
    election = StudentCouncilElection.query.order_by(StudentCouncilElection.id.desc()).first()
    if not election:
        election = StudentCouncilElection(
            title='انتخابات مجلس الطلبة',
            status='inactive'
        )
        db.session.add(election)
        db.session.commit()
    return election


class StudentNotification(db.Model):
    """نموذج تنبيهات الطلاب"""
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    notification_type = db.Column(db.String(50), nullable=False)  # star_added, star_updated, etc.
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # علاقة مع الطالب
    student = db.relationship('Student', backref='notifications')

class Attendance(db.Model):
    """نموذج تسجيل الغياب والحضور"""
    id = db.Column(db.Integer, primary_key=True)
    date = db.Column(db.Date, nullable=False)  # تاريخ الحصة
    period = db.Column(db.String(20), nullable=False)  # الحصة (الأولى، الثانية، إلخ)
    grade = db.Column(db.String(20), nullable=False)  # الصف
    section = db.Column(db.String(10), nullable=False)  # الفصل
    teacher_name = db.Column(db.String(100), nullable=False)  # اسم المعلم المسجل
    teacher_id = db.Column(db.String(20), nullable=False)  # رقم المعلم المدني
    attendance_data = db.Column(db.Text, nullable=False)  # بيانات الحضور والغياب (JSON)
    created_at = db.Column(db.DateTime, default=get_kuwait_time)
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)
    
    # فهرس مركب لضمان عدم تكرار التسجيل لنفس التاريخ والحصة والصف والفصل
    __table_args__ = (
        db.UniqueConstraint('date', 'period', 'grade', 'section', name='unique_attendance_record'),
    )

class StarPoll(db.Model):
    """نموذج دورات تصويت نجوم المدرسة"""
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)  # عنوان الدورة
    grade = db.Column(db.String(50), nullable=False)   # الصف الدراسي
    description = db.Column(db.Text, nullable=True)    # وصف الدورة
    start_date = db.Column(db.DateTime, nullable=False) # تاريخ بداية التصويت
    end_date = db.Column(db.DateTime, nullable=False)   # تاريخ نهاية التصويت
    status = db.Column(db.String(20), nullable=False, default='active')  # active, ended, paused
    created_by = db.Column(db.String(100), nullable=True)  # من أنشأ الدورة
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def is_active(self):
        """التحقق من أن الدورة نشطة حالياً"""
        now = get_kuwait_time()
        # تحويل التواريخ من قاعدة البيانات إلى timezone-aware
        start_date = self.start_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.start_date else None
        end_date = self.end_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.end_date else None
        
        if not start_date or not end_date:
            return False
            
        return self.status == 'active' and start_date <= now <= end_date
    
    def get_status(self):
        """الحصول على حالة الدورة الفعلية"""
        now = get_kuwait_time()
        
        if self.status != 'active':
            return 'معطلة'
        
        # تحويل التواريخ من قاعدة البيانات إلى timezone-aware
        start_date = self.start_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.start_date else None
        end_date = self.end_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.end_date else None
        
        if not start_date or not end_date:
            return 'معطلة'
        elif now < start_date:
            return 'قادمة'
        elif now > end_date:
            return 'منتهية'
        else:
            return 'نشطة'
    
    def time_remaining(self):
        """حساب الوقت المتبقي أو الوقت حتى البداية"""
        now = get_kuwait_time()
        
        # تحويل التواريخ من قاعدة البيانات إلى timezone-aware
        start_date = self.start_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.start_date else None
        end_date = self.end_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.end_date else None
        
        if not start_date or not end_date:
            return "غير متاح"
        
        if now > end_date:
            # الدورة انتهت
            return "انتهت"
        elif now < start_date:
            # الدورة لم تبدأ بعد
            remaining = start_date - now
            days = remaining.days
            hours = remaining.seconds // 3600
            if days > 0:
                return f"تبدأ خلال {days} يوم و {hours} ساعة"
            elif hours > 0:
                minutes = (remaining.seconds % 3600) // 60
                return f"تبدأ خلال {hours} ساعة و {minutes} دقيقة"
            else:
                minutes = remaining.seconds // 60
                return f"تبدأ خلال {minutes} دقيقة"
        else:
            # الدورة نشطة
            remaining = end_date - now
            days = remaining.days
            hours = remaining.seconds // 3600
            if days > 0:
                return f"ينتهي خلال {days} يوم و {hours} ساعة"
            elif hours > 0:
                minutes = (remaining.seconds % 3600) // 60
                return f"ينتهي خلال {hours} ساعة و {minutes} دقيقة"
            else:
                minutes = remaining.seconds // 60
                return f"ينتهي خلال {minutes} دقيقة"
    
    def update_status_if_needed(self):
        """تحديث حالة الدورة تلقائياً إذا انتهت"""
        now = get_kuwait_time()
        end_date = self.end_date.replace(tzinfo=ZoneInfo("Asia/Kuwait")) if self.end_date else None
        
        if end_date and now > end_date and self.status == 'active':
            self.status = 'ended'
            db.session.commit()
            return True
        return False

class StarNomination(db.Model):
    """نموذج ترشيحات نجوم المدرسة من المعلمين"""
    id = db.Column(db.Integer, primary_key=True)
    poll_id = db.Column(db.Integer, db.ForeignKey('star_poll.id'), nullable=False)
    poll_title = db.Column(db.String(200), nullable=False)  # عنوان الدورة
    grade = db.Column(db.String(50), nullable=False)        # الصف الدراسي
    section = db.Column(db.String(10), nullable=False)      # الشعبة
    
    # بيانات الطالب المرشح
    student_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    student_civil_id = db.Column(db.String(20), nullable=False)
    
    # بيانات المعلم المرشح
    teacher_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    teacher_name = db.Column(db.String(100), nullable=False)
    teacher_subject = db.Column(db.String(100), nullable=True)
    
    # معايير التقييم (1-5 نجوم) - للطلاب العاديين
    academic_excellence = db.Column(db.Integer, nullable=True)      # التميز الأكاديمي
    behavior_discipline = db.Column(db.Integer, nullable=True)      # السلوك والانضباط
    activity_participation = db.Column(db.Integer, nullable=True)  # المشاركة في الأنشطة
    peer_cooperation = db.Column(db.Integer, nullable=True)         # التعاون مع الزملاء
    attendance = db.Column(db.Integer, nullable=True)              # الحضور
    
    # معايير التقييم (1-5 نجوم) - لأفضل فصل
    discipline_commitment = db.Column(db.Integer, nullable=True)     # الانضباط والالتزام
    cleanliness_care = db.Column(db.Integer, nullable=True)         # النظافة والاهتمام بالفصل
    cooperation_teamwork = db.Column(db.Integer, nullable=True)     # التعاون وروح الفريق
    academic_achievement = db.Column(db.Integer, nullable=True)     # التحصيل الدراسي والإنجاز الأكاديمي
    
    # حقول إضافية لأفضل فصل
    class_grade = db.Column(db.String(20), nullable=True)           # الصف المختار لأفضل فصل
    class_section = db.Column(db.String(10), nullable=True)         # الشعبة المختارة لأفضل فصل
    
    # ملاحظات المعلم
    teacher_notes = db.Column(db.Text, nullable=True)
    
    # تواريخ
    nomination_date = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # العلاقات
    poll = db.relationship('StarPoll', backref='nominations')
    student = db.relationship('Student', backref='star_nominations')
    teacher = db.relationship('User', backref='star_nominations')
    
    def get_total_score(self):
        """حساب المجموع الكلي للتقييم"""
        if self.grade == 'أفضل فصل':
            # حساب مجموع معايير أفضل فصل
            return ((self.discipline_commitment or 0) + (self.cleanliness_care or 0) + 
                    (self.activity_participation or 0) + (self.cooperation_teamwork or 0) + (self.academic_achievement or 0))
        else:
            # حساب مجموع معايير الطالب العادي
            return ((self.academic_excellence or 0) + (self.behavior_discipline or 0) + 
                    (self.activity_participation or 0) + (self.peer_cooperation or 0) + (self.attendance or 0))
    
    def get_average_score(self):
        """حساب متوسط التقييم"""
        return round(self.get_total_score() / 5, 2)

class Violation(db.Model):
    """نموذج المخالفات العامة"""
    id = db.Column(db.Integer, primary_key=True)
    violation_text = db.Column(db.Text, nullable=False)  # نص المخالفة
    created_by = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)  # منشئ المخالفة
    created_at = db.Column(db.DateTime, default=get_kuwait_time)  # تاريخ الإنشاء
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)  # تاريخ التحديث
    
    # العلاقات
    creator = db.relationship('User', backref='violations')

class Pledge(db.Model):
    """نموذج التعهدات"""
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)  # الرقم المدني للطالب
    student_name = db.Column(db.String(100), nullable=False)  # اسم الطالب
    grade = db.Column(db.String(20), nullable=False)  # الصف
    section = db.Column(db.String(10), nullable=False)  # الشعبة
    pledge_date = db.Column(db.Date, nullable=False)  # تاريخ التعهد
    violation_reason = db.Column(db.Text, nullable=False)  # سبب التعهد (من جدول violation)
    additional_notes = db.Column(db.Text, nullable=True)  # ملاحظات أخرى
    created_by = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)  # منشئ التعهد
    created_at = db.Column(db.DateTime, default=get_kuwait_time)  # تاريخ الإنشاء
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)  # تاريخ التحديث
    
    # العلاقات
    student = db.relationship('Student', backref='pledges')
    creator = db.relationship('User', backref='pledges')

class Class(db.Model):
    """نموذج الفصول"""
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)  # الرقم المدني للطالب
    student_name = db.Column(db.String(100), nullable=False)  # اسم الطالب
    grade = db.Column(db.String(20), nullable=False)  # الصف
    section = db.Column(db.String(10), nullable=False)  # الشعبة
    class_start_date = db.Column(db.Date, nullable=False)  # تاريخ بداية الفصل
    class_end_date = db.Column(db.Date, nullable=False)  # تاريخ نهاية الفصل
    class_days = db.Column(db.Integer, nullable=False)  # عدد أيام الفصل
    violation_reason = db.Column(db.Text, nullable=False)  # سبب الفصل
    additional_notes = db.Column(db.Text, nullable=True)  # ملاحظات أخرى
    status = db.Column(db.String(20), nullable=False, default='active')  # حالة الفصل
    created_by = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)  # منشئ الفصل
    created_at = db.Column(db.DateTime, default=get_kuwait_time)  # تاريخ الإنشاء
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)  # تاريخ التحديث
    
    # العلاقات
    student = db.relationship('Student', backref='classes')
    creator = db.relationship('User', backref='created_classes')
    
    def update_status(self):
        """تحديث حالة الفصل بناءً على التاريخ الحالي"""
        today = get_kuwait_time().date()
        if self.class_start_date <= today <= self.class_end_date:
            self.status = 'active'
        else:
            self.status = 'notactive'

class Summons(db.Model):
    """نموذج استدعاءات أولياء الأمور"""
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)  # الرقم المدني للطالب
    student_name = db.Column(db.String(100), nullable=False)  # اسم الطالب
    grade = db.Column(db.String(20), nullable=False)  # الصف
    section = db.Column(db.String(10), nullable=False)  # الشعبة
    summons_date = db.Column(db.Date, nullable=False)  # تاريخ الاستدعاء
    reason = db.Column(db.Text, nullable=False)  # سبب الاستدعاء
    subject = db.Column(db.String(100), nullable=False)  # المادة
    teacher_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)  # الرقم المدني للمعلم
    teacher_name = db.Column(db.String(100), nullable=False)  # اسم المعلم
    created_by_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)  # منشئ الاستدعاء
    created_by_name = db.Column(db.String(100), nullable=False)  # اسم منشئ الاستدعاء
    created_at = db.Column(db.DateTime, default=get_kuwait_time)  # تاريخ الإنشاء
    status = db.Column(db.String(20), default='pending')  # حالة الاستدعاء (pending, completed, cancelled)
    
    # العلاقات
    student = db.relationship('Student', backref='summons')
    teacher = db.relationship('User', foreign_keys=[teacher_civil_id], backref='summons_as_teacher')
    creator = db.relationship('User', foreign_keys=[created_by_civil_id], backref='summons_as_creator')

# سجل خروج الطالب من المدرسة
class StudentCheckout(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    period = db.Column(db.String(20), nullable=False)  # الحصة
    checkout_date = db.Column(db.Date, nullable=False)
    checkout_time = db.Column(db.Time, nullable=False)
    teacher_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    teacher_name = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=get_kuwait_time)

    student = db.relationship('Student', backref='checkouts')
    teacher = db.relationship('User', foreign_keys=[teacher_civil_id], backref='student_checkouts')
    
    def update_status(self):
        return self.status

class NegativeBehavior(db.Model):
    """نموذج السلوك السلبي"""
    id = db.Column(db.Integer, primary_key=True)
    # بيانات الطالب
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    # الحصة
    period = db.Column(db.String(20), nullable=False)  # الأولى، الثانية، ...
    # نوع السلبية
    negativity_type = db.Column(db.String(200), nullable=False)
    details = db.Column(db.Text, nullable=True)
    # بيانات المعلم
    teacher_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    teacher_name = db.Column(db.String(100), nullable=False)
    teacher_subject = db.Column(db.String(100), nullable=True)
    # التحكم في الصلاحيات
    created_by = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    created_at = db.Column(db.DateTime, default=get_kuwait_time)
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)

    # علاقات
    student = db.relationship('Student', backref='negative_behaviors')
    creator = db.relationship('User', foreign_keys=[created_by], backref='negative_behaviors')

class PositiveBehavior(db.Model):
    """نموذج السلوك الإيجابي"""
    id = db.Column(db.Integer, primary_key=True)
    # بيانات الطالب
    student_civil_id = db.Column(db.String(20), db.ForeignKey('student.civil_id'), nullable=False)
    student_name = db.Column(db.String(100), nullable=False)
    grade = db.Column(db.String(20), nullable=False)
    section = db.Column(db.String(10), nullable=False)
    # الحصة
    period = db.Column(db.String(20), nullable=False)  # الأولى، الثانية، ...
    # نوع الإيجابية
    positivity_type = db.Column(db.String(200), nullable=False)
    details = db.Column(db.Text, nullable=True)
    # بيانات المعلم
    teacher_civil_id = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    teacher_name = db.Column(db.String(100), nullable=False)
    teacher_subject = db.Column(db.String(100), nullable=True)
    # التحكم في الصلاحيات
    created_by = db.Column(db.String(20), db.ForeignKey('user.civil_id'), nullable=False)
    created_at = db.Column(db.DateTime, default=get_kuwait_time)
    updated_at = db.Column(db.DateTime, default=get_kuwait_time, onupdate=get_kuwait_time)

    # علاقات
    student = db.relationship('Student', backref='positive_behaviors')
    creator = db.relationship('User', foreign_keys=[created_by], backref='positive_behaviors')

@app.route('/')
def home():
    news_list = News.query.order_by(News.id.desc()).limit(6).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    today_date = get_kuwait_time().date()
    today_date = get_kuwait_time().date()
    today_date = get_kuwait_time().date()
    today_date = get_kuwait_time().date()
    today_date = get_kuwait_time().date()
    return render_template('index.html', news_list=news_list, school_settings=school_settings, current_year=current_year)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        civil_id = request.form['civil_id']
        password = request.form['password']
        user = User.query.filter_by(civil_id=civil_id).first()
        if user and check_password_hash(user.password, password):
            session['civil_id'] = user.civil_id
            session['name'] = user.name
            session['role'] = user.role
            flash('تم تسجيل الدخول بنجاح!', 'success')
            # توجيه جميع الصلاحيات إلى لوحة التحكم
            return redirect(url_for('admin_dashboard'))
        else:
            flash('الرقم المدني أو كلمة المرور غير صحيحة', 'danger')
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('login.html', school_settings=school_settings, current_year=current_year)

@app.route('/admin')
def admin_dashboard():
    # السماح لجميع الصلاحيات بالدخول إلى لوحة التحكم طالما أن المستخدم مسجل دخول
    if 'civil_id' in session and 'role' in session:
        # جلب عدد الاستفسارات المعلقة (قيد المراجعة)
        try:
            pending_inquiries_count = Inquiry.query.filter_by(status='قيد المراجعة').count()
        except Exception as e:
            # إذا كان هناك خطأ في قاعدة البيانات، عرض رسالة للمشرف
            pending_inquiries_count = 0
            flash('يوجد مشكلة في قاعدة البيانات. يرجى الضغط على زر "إصلاح قاعدة البيانات" لحل المشكلة.', 'warning')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('admin.html', pending_inquiries_count=pending_inquiries_count, school_settings=school_settings, current_year=current_year, session=session)
    return redirect(url_for('login'))

@app.route('/user')
def user_dashboard():
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    try:
        # حساب الاستفسارات غير المقروءة للمستخدم
        unread_inquiries_count = Inquiry.query.filter_by(
            student_civil_id=session['civil_id'],
            status='تم الرد',
            is_read=False
        ).count()
        
        # التحقق من تفعيل استفسارات المعلمين
        teacher_inquiries_enabled = get_system_setting('teacher_inquiries_enabled', '1')
        
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_home.html', 
                             unread_inquiries_count=unread_inquiries_count,
                             teacher_inquiries_enabled=teacher_inquiries_enabled,
                             school_settings=school_settings,
                             current_year=current_year)
    except Exception as e:
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_home.html', 
                             unread_inquiries_count=0,
                             teacher_inquiries_enabled='1',
                             school_settings=school_settings,
                             current_year=current_year)

@app.route('/user_home')
def user_home():
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    try:
        # حساب الاستفسارات غير المقروءة للمستخدم
        unread_inquiries_count = Inquiry.query.filter_by(
            student_civil_id=session['civil_id'],
            status='تم الرد',
            is_read=False
        ).count()
        
        # التحقق من تفعيل استفسارات المعلمين
        teacher_inquiries_enabled = get_system_setting('teacher_inquiries_enabled', '1')
        
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_home.html', 
                             unread_inquiries_count=unread_inquiries_count,
                             teacher_inquiries_enabled=teacher_inquiries_enabled,
                             school_settings=school_settings,
                             current_year=current_year)
    except Exception as e:
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_home.html', 
                             unread_inquiries_count=0,
                             teacher_inquiries_enabled='1',
                             school_settings=school_settings,
                             current_year=current_year)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# Student-specific logout to return to student login page
@app.route('/student_logout')
def student_logout():
    try:
        session.pop('student_civil_id', None)
    except Exception:
        # Fallback to clearing session if pop fails for any reason
        session.clear()
    return redirect(url_for('student_login'))

@app.route('/admin/users', methods=['GET', 'POST'])
def admin_users():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    if request.method == 'POST':
        civil_id = request.form.get('civil_id')
        name = request.form.get('name')
        subject = request.form.get('subject')
        subject_other = request.form.get('subject_other')
        if subject_other and subject_other.strip():
            subject = subject_other.strip()
        password = request.form.get('password')
        role = request.form.get('role')
        job_title = request.form.get('job_title')
        # منع مشرف المحتوى من تعيين صلاحيات أعلى عند الإضافة
        if session.get('role') == 'مشرف محتوى':
            role = 'عادي'
        # قبول أي طول للرقم المدني بشرط أن يكون أرقام فقط
        if not civil_id or not civil_id.isdigit():
            flash('رقم المعلم يجب أن يكون رقمًا فقط', 'danger')
        elif User.query.filter_by(civil_id=civil_id).first():
            flash('المستخدم بهذا الرقم المدني موجود بالفعل', 'danger')
        elif not subject or not subject.strip():
            flash('يجب اختيار أو إدخال المادة', 'danger')
        elif not job_title or not job_title.strip():
            flash('يجب اختيار المسمى الوظيفي', 'danger')
        else:
            hashed_password = generate_password_hash(password)
            user = User(civil_id=civil_id, name=name, subject=subject, password=hashed_password, role=role, job_title=job_title)
            db.session.add(user)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='users',
                record_id=civil_id,
                new_data={
                    'civil_id': civil_id,
                    'name': name,
                    'subject': subject,
                    'role': role,
                    'job_title': job_title
                },
                description=f'تم إضافة مستخدم جديد: {name}'
            )
            
            flash('تم إضافة المستخدم بنجاح', 'success')
        return redirect(url_for('admin_users'))
    users = User.query.all()
    subjects = sorted(set(u.subject for u in users if u.subject and u.subject.strip() != '-'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_users.html', users=users, subjects=subjects, school_settings=school_settings, current_year=current_year)

@app.route('/admin/users/edit/<civil_id>', methods=['GET', 'POST'])
def edit_user(civil_id):
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    user = User.query.filter_by(civil_id=civil_id).first_or_404()
    users = User.query.all()
    subjects = sorted(set(u.subject for u in users if u.subject and u.subject.strip() != '-'))
    if request.method == 'POST':
        name = request.form.get('name')
        subject = request.form.get('subject')
        subject_other = request.form.get('subject_other')
        if subject_other and subject_other.strip():
            subject = subject_other.strip()
        password = request.form.get('password')
        role = request.form.get('role')
        job_title = request.form.get('job_title')
        # منع مشرف المحتوى من تغيير الصلاحية عند التعديل
        if session.get('role') == 'مشرف محتوى':
            role = user.role
        # حفظ البيانات القديمة قبل التعديل
        old_data = {
            'civil_id': user.civil_id,
            'name': user.name,
            'subject': user.subject,
            'role': user.role,
            'job_title': user.job_title
        }
        
        user.name = name
        user.subject = subject
        if password:
            user.password = generate_password_hash(password)
        user.role = role
        user.job_title = job_title
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='تعديل',
            table_name='users',
            record_id=civil_id,
            old_data=old_data,
            new_data={
                'civil_id': user.civil_id,
                'name': user.name,
                'subject': user.subject,
                'role': user.role,
                'job_title': user.job_title
            },
            description=f'تم تعديل بيانات المستخدم: {name}'
        )
        
        flash('تم تعديل بيانات المستخدم بنجاح', 'success')
        return redirect(url_for('admin_users'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('edit_user.html', user=user, subjects=subjects, school_settings=school_settings, current_year=current_year)

@app.route('/admin/users/delete/<civil_id>', methods=['POST'])
def delete_user(civil_id):
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    user = User.query.filter_by(civil_id=civil_id).first_or_404()
    
    # حفظ بيانات المستخدم قبل الحذف
    user_data = {
        'civil_id': user.civil_id,
        'name': user.name,
        'subject': user.subject,
        'role': user.role,
        'job_title': user.job_title
    }
    
    db.session.delete(user)
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='users',
        record_id=civil_id,
        old_data=user_data,
        description=f'تم حذف المستخدم: {user_data["name"]}'
    )
    
    flash('تم حذف المستخدم', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/users/delete_all', methods=['POST'])
def delete_all_users():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    deleted = User.query.filter(User.role != 'مشرف', User.role != 'مشرف محتوى').delete()
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='users',
        description=f'تم حذف {deleted} مستخدم عادي'
    )
    
    flash(f'تم حذف {deleted} مستخدم عادي بنجاح. لم يتم حذف أي مشرف أو مشرف محتوى.', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/users/upload', methods=['POST'])
def upload_users():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    file = request.files.get('excel_file')
    if not file:
        flash('يرجى اختيار ملف إكسل', 'danger')
        return redirect(url_for('admin_users'))
    try:
        df = pd.read_excel(file, engine='openpyxl')
        required_cols = ['الرقم المدني', 'الاسم', 'المادة', 'كلمة المرور', 'الصلاحية', 'المسمى الوظيفي']
        if not all(col in df.columns for col in required_cols):
            flash('ملف الإكسل يجب أن يحتوي على الأعمدة: ' + ', '.join(required_cols), 'danger')
            return redirect(url_for('admin_users'))
        added = 0
        for _, row in df.iterrows():
            civil_id = str(row['الرقم المدني']) if pd.notna(row['الرقم المدني']) and str(row['الرقم المدني']).strip() else '-'
            name = str(row['الاسم']) if pd.notna(row['الاسم']) and str(row['الاسم']).strip() else '-'
            subject = str(row['المادة']) if pd.notna(row['المادة']) and str(row['المادة']).strip() else '-'
            password = str(row['كلمة المرور']) if pd.notna(row['كلمة المرور']) and str(row['كلمة المرور']).strip() else '-'
            role = str(row['الصلاحية']) if pd.notna(row['الصلاحية']) and str(row['الصلاحية']).strip() else '-'
            job_title = str(row['المسمى الوظيفي']) if pd.notna(row['المسمى الوظيفي']) and str(row['المسمى الوظيفي']).strip() else '-'
            # قبول أي رقم مدني رقمي بدون تقييد بطول 12 خانة
            if civil_id and civil_id.isdigit() and not User.query.filter_by(civil_id=civil_id).first():
                hashed_password = generate_password_hash(password)
                user = User(civil_id=civil_id, name=name, subject=subject, password=hashed_password, role=role, job_title=job_title)
                db.session.add(user)
                added += 1
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='إضافة',
            table_name='users',
            description=f'تم رفع ملف إكسل وإضافة {added} مستخدم جديد'
        )
        
        flash(f'تمت إضافة {added} مستخدم جديد', 'success')
    except Exception as e:
        flash('حدث خطأ أثناء معالجة الملف: ' + str(e), 'danger')
    return redirect(url_for('admin_users'))

@app.route('/admin/users/template')
def download_users_template():
    output = io.BytesIO()
    df = pd.DataFrame(columns=['الرقم المدني', 'الاسم', 'المادة', 'كلمة المرور', 'الصلاحية', 'المسمى الوظيفي'])
    df.to_excel(output, index=False, engine='openpyxl')
    output.seek(0)
    return send_file(output, as_attachment=True, download_name='users_template.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/admin/special_cases', methods=['GET', 'POST'])
def admin_special_cases():
    """صفحة إدارة الحالات الخاصة - للمشرف والأخصائي فقط"""
    if 'role' not in session or session['role'] not in ['مشرف', 'أخصائي']:
        flash('ليس لديك صلاحية للوصول إلى هذه الصفحة', 'danger')
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'POST':
        student_id = request.form.get('student_id')
        grade = request.form.get('grade')
        section = request.form.get('section')
        status = request.form.get('status')
        action = request.form.get('action')
        
        if not all([student_id, grade, section, status]):
            return jsonify({'success': False, 'message': 'الحقول المطلوبة: الطالب، الصف، الشعبة، والحالة'})
        
        # الحصول على بيانات الطالب
        student = Student.query.filter_by(civil_id=student_id).first()
        if not student:
            return jsonify({'success': False, 'message': 'الطالب غير موجود'})
        
        try:
            # إنشاء حالة خاصة جديدة
            special_case = SpecialCase(
                student_id=student_id,
                student_name=student.name,
                grade=grade,
                section=section,
                status=status,
                action=action,
                created_by=session['civil_id']
            )
            
            db.session.add(special_case)
            db.session.commit()
            
            # تسجيل العملية
            log_activity(
                operation_type='إضافة',
                table_name='special_cases',
                record_id=str(special_case.id),
                new_data={
                    'student_id': student_id,
                    'student_name': student.name,
                    'grade': grade,
                    'section': section,
                    'status': status,
                    'action': action
                },
                description=f'تم إضافة حالة خاصة للطالب: {student.name}'
            )
            
            return jsonify({'success': True, 'message': 'تم تسجيل الحالة الخاصة بنجاح'})
            
        except Exception as e:
            db.session.rollback()
            return jsonify({'success': False, 'message': f'حدث خطأ أثناء تسجيل الحالة: {str(e)}'})
    
    # عرض الصفحة
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_special_cases.html', school_settings=school_settings, current_year=current_year)

@app.route('/api/special_cases/grades')
def api_special_cases_grades():
    """API للحصول على قائمة الصفوف من جدول الطلاب"""
    try:
        grades = db.session.query(Student.grade).distinct().all()
        grades_list = [grade[0] for grade in grades if grade[0]]
        return jsonify(sorted(grades_list))
    except Exception as e:
        return jsonify([])

@app.route('/api/special_cases/sections')
def api_special_cases_sections():
    """API للحصول على قائمة الشعب حسب الصف"""
    try:
        grade = request.args.get('grade')
        if not grade:
            return jsonify([])
        
        sections = db.session.query(Student.section).filter_by(grade=grade).distinct().all()
        sections_list = [section[0] for section in sections if section[0]]
        return jsonify(sorted(sections_list))
    except Exception as e:
        return jsonify([])

@app.route('/api/special_cases/students')
def api_special_cases_students():
    """API للحصول على قائمة الطلاب حسب الصف والشعبة"""
    try:
        grade = request.args.get('grade')
        section = request.args.get('section')
        
        if not grade or not section:
            return jsonify([])
        
        students = Student.query.filter_by(grade=grade, section=section).all()
        students_list = [{'civil_id': student.civil_id, 'name': student.name} for student in students]
        return jsonify(students_list)
    except Exception as e:
        return jsonify([])

@app.route('/api/special_cases')
def api_special_cases():
    """API للحصول على قائمة الحالات الخاصة"""
    try:
        special_cases = SpecialCase.query.order_by(SpecialCase.created_at.desc()).all()
        cases_list = []
        
        for case in special_cases:
            cases_list.append({
                'id': case.id,
                'student_id': case.student_id,
                'student_name': case.student_name,
                'grade': case.grade,
                'section': case.section,
                'status': case.status,
                'action': case.action,
                'created_at': case.created_at.strftime('%Y-%m-%d %H:%M')
            })
        
        return jsonify({'success': True, 'special_cases': cases_list})
    except Exception as e:
        return jsonify({'success': False, 'message': f'خطأ في تحميل البيانات: {str(e)}'})

@app.route('/api/special_cases/<int:case_id>')
def api_get_special_case(case_id):
    """API للحصول على حالة خاصة محددة"""
    try:
        special_case = SpecialCase.query.get_or_404(case_id)
        
        case_data = {
            'id': special_case.id,
            'student_id': special_case.student_id,
            'student_name': special_case.student_name,
            'grade': special_case.grade,
            'section': special_case.section,
            'status': special_case.status,
            'action': special_case.action,
            'created_at': special_case.created_at.strftime('%Y-%m-%d %H:%M')
        }
        
        return jsonify({'success': True, 'special_case': case_data})
    except Exception as e:
        return jsonify({'success': False, 'message': f'خطأ في تحميل البيانات: {str(e)}'})

@app.route('/admin/special_cases/edit', methods=['POST'])
def edit_special_case():
    """تعديل حالة خاصة"""
    if 'role' not in session or session['role'] not in ['مشرف', 'أخصائي']:
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لهذا الإجراء'})
    
    case_id = request.form.get('case_id')
    student_id = request.form.get('student_id')
    grade = request.form.get('grade')
    section = request.form.get('section')
    status = request.form.get('status')
    action = request.form.get('action')
    
    if not all([case_id, student_id, grade, section, status]):
        return jsonify({'success': False, 'message': 'الحقول المطلوبة: الطالب، الصف، الشعبة، والحالة'})
    
    try:
        special_case = SpecialCase.query.get_or_404(case_id)
        
        # حفظ البيانات القديمة للتسجيل
        old_data = {
            'student_id': special_case.student_id,
            'student_name': special_case.student_name,
            'grade': special_case.grade,
            'section': special_case.section,
            'status': special_case.status,
            'action': special_case.action
        }
        
        # الحصول على بيانات الطالب الجديد
        student = Student.query.filter_by(civil_id=student_id).first()
        if not student:
            return jsonify({'success': False, 'message': 'الطالب غير موجود'})
        
        # تحديث البيانات
        special_case.student_id = student_id
        special_case.student_name = student.name
        special_case.grade = grade
        special_case.section = section
        special_case.status = status
        special_case.action = action or ''
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='تعديل',
            table_name='special_cases',
            record_id=str(case_id),
            old_data=old_data,
            new_data={
                'student_id': student_id,
                'student_name': student.name,
                'grade': grade,
                'section': section,
                'status': status,
                'action': action or ''
            },
            description=f'تم تعديل حالة خاصة للطالب: {student.name}'
        )
        
        return jsonify({'success': True, 'message': 'تم تحديث الحالة الخاصة بنجاح'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء تحديث الحالة: {str(e)}'})

@app.route('/admin/special_cases/delete/<int:case_id>', methods=['POST'])
def delete_special_case(case_id):
    """حذف حالة خاصة"""
    if 'role' not in session or session['role'] not in ['مشرف', 'أخصائي']:
        return jsonify({'success': False, 'message': 'ليس لديك صلاحية لهذا الإجراء'})
    
    try:
        special_case = SpecialCase.query.get_or_404(case_id)
        
        # تسجيل العملية قبل الحذف
        log_activity(
            operation_type='حذف',
            table_name='special_cases',
            record_id=str(case_id),
            old_data={
                'student_id': special_case.student_id,
                'student_name': special_case.student_name,
                'grade': special_case.grade,
                'section': special_case.section,
                'status': special_case.status,
                'action': special_case.action
            },
            description=f'تم حذف حالة خاصة للطالب: {special_case.student_name}'
        )
        
        db.session.delete(special_case)
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'تم حذف الحالة الخاصة بنجاح'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء حذف الحالة: {str(e)}'})

@app.route('/admin/seats', methods=['GET', 'POST'])
def admin_seats():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        civil_id = request.form.get('civil_id')
        name = request.form.get('name')
        seat_number = request.form.get('seat_number')
        main_committee = request.form.get('main_committee')
        sub_committee = request.form.get('sub_committee')
        location = request.form.get('location')
        if len(civil_id) != 12 or not civil_id.isdigit():
            flash('الرقم المدني يجب أن يكون 12 رقمًا', 'danger')
        elif Seat.query.filter_by(civil_id=civil_id).first():
            flash('يوجد رقم جلوس مسجل لهذا الرقم المدني بالفعل', 'danger')
        else:
            seat = Seat(civil_id=civil_id, name=name, seat_number=seat_number, main_committee=main_committee, sub_committee=sub_committee, location=location)
            db.session.add(seat)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='seats',
                record_id=civil_id,
                new_data={
                    'civil_id': civil_id,
                    'name': name,
                    'seat_number': seat_number,
                    'main_committee': main_committee,
                    'sub_committee': sub_committee,
                    'location': location
                },
                description=f'تم إضافة رقم جلوس للطالب: {name}'
            )
            
            flash('تم تسجيل رقم الجلوس بنجاح', 'success')
        return redirect(url_for('admin_seats'))
    seats = Seat.query.all()
    main_committees = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة']
    sub_committees = [str(i) for i in range(1, 11)]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_seats.html', seats=seats, main_committees=main_committees, sub_committees=sub_committees, school_settings=school_settings, current_year=current_year)

@app.route('/admin/seats/upload', methods=['POST'])
def upload_seats():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    file = request.files.get('excel_file')
    if not file:
        flash('يرجى اختيار ملف إكسل', 'danger')
        return redirect(url_for('admin_seats'))
    try:
        df = pd.read_excel(file, engine='openpyxl')
        required_cols = ['الرقم المدني', 'الاسم', 'رقم الجلوس', 'اللجنة الرئيسية', 'اللجنة الفرعية', 'موقع اللجنة']
        if not all(col in df.columns for col in required_cols):
            flash('ملف الإكسل يجب أن يحتوي على الأعمدة: الرقم المدني، الاسم، رقم الجلوس، اللجنة الرئيسية، اللجنة الفرعية، موقع اللجنة', 'danger')
            return redirect(url_for('admin_seats'))
        added = 0
        for _, row in df.iterrows():
            civil_id = str(row['الرقم المدني'])
            name = str(row['الاسم'])
            seat_number = str(row['رقم الجلوس'])
            main_committee = str(row['اللجنة الرئيسية'])
            sub_committee = str(row['اللجنة الفرعية'])
            location = str(row['موقع اللجنة'])
            if len(civil_id) == 12 and civil_id.isdigit() and not Seat.query.filter_by(civil_id=civil_id).first():
                seat = Seat(civil_id=civil_id, name=name, seat_number=seat_number, main_committee=main_committee, sub_committee=sub_committee, location=location)
                db.session.add(seat)
                added += 1
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='إضافة',
            table_name='seats',
            description=f'تم رفع ملف إكسل وإضافة {added} رقم جلوس جديد'
        )
        
        flash(f'تمت إضافة {added} رقم جلوس جديد', 'success')
    except Exception as e:
        flash('حدث خطأ أثناء معالجة الملف: ' + str(e), 'danger')
    return redirect(url_for('admin_seats'))

@app.route('/admin/seats/template')
def download_seats_template():
    output = io.BytesIO()
    df = pd.DataFrame(columns=['الرقم المدني', 'الاسم', 'رقم الجلوس', 'اللجنة الرئيسية', 'اللجنة الفرعية', 'موقع اللجنة'])
    df.to_excel(output, index=False, engine='openpyxl')
    output.seek(0)
    return send_file(output, as_attachment=True, download_name='seats_template.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/admin/seats/export')
def export_seats():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    seats = Seat.query.all()
    df = pd.DataFrame([
        {
            'الرقم المدني': s.civil_id,
            'الاسم': s.name,
            'رقم الجلوس': s.seat_number,
            'اللجنة الرئيسية': s.main_committee,
            'اللجنة الفرعية': s.sub_committee,
            'موقع اللجنة': s.location
        } for s in seats
    ])
    output = io.BytesIO()
    df.to_excel(output, index=False, engine='openpyxl')
    output.seek(0)
    return send_file(output, as_attachment=True, download_name='seats_export.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/admin/seats/print_committees')
def print_committees():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    # الحصول على الفلاتر من URL
    name_filter = request.args.get('name_filter', '').strip()
    main_filter = request.args.get('main_filter', '').strip()
    sub_filter = request.args.get('sub_filter', '').strip()
    
    # بناء الاستعلام
    query = Seat.query
    
    # تطبيق الفلاتر
    if name_filter:
        query = query.filter(Seat.name.contains(name_filter))
    if main_filter:
        query = query.filter(Seat.main_committee == main_filter)
    if sub_filter:
        query = query.filter(Seat.sub_committee == sub_filter)
    
    # الحصول على البيانات مرتبة حسب اللجنة الرئيسية ثم الفرعية ثم رقم الجلوس
    seats = query.order_by(Seat.main_committee, Seat.sub_committee, Seat.seat_number).all()
    
    # تنظيم البيانات حسب اللجان
    committees_data = {}
    for seat in seats:
        main_key = seat.main_committee
        sub_key = seat.sub_committee
        
        if main_key not in committees_data:
            committees_data[main_key] = {}
        if sub_key not in committees_data[main_key]:
            committees_data[main_key][sub_key] = []
        
        committees_data[main_key][sub_key].append(seat)
    
    # الحصول على إعدادات المدرسة
    school_settings = get_school_settings()
    
    return render_template('print_committees.html', 
                         committees_data=committees_data,
                         school_settings=school_settings)

@app.route('/admin/seats/delete_all', methods=['POST'])
def delete_all_seats():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    deleted = Seat.query.delete()
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='seats',
        description=f'تم حذف جميع بيانات أرقام الجلوس ({deleted} سجل)'
    )
    
    flash(f'تم حذف جميع بيانات أرقام الجلوس ({deleted} سجل)', 'success')
    return redirect(url_for('admin_seats'))

@app.route('/admin/seats/delete/<civil_id>', methods=['POST'])
def delete_seat(civil_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    seat = Seat.query.filter_by(civil_id=civil_id).first_or_404()
    
    # حفظ بيانات السجل قبل الحذف
    seat_data = {
        'civil_id': seat.civil_id,
        'name': seat.name,
        'seat_number': seat.seat_number,
        'main_committee': seat.main_committee,
        'sub_committee': seat.sub_committee,
        'location': seat.location
    }
    
    db.session.delete(seat)
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='seats',
        record_id=civil_id,
        old_data=seat_data,
        description=f'تم حذف رقم جلوس للطالب: {seat_data["name"]}'
    )
    
    flash('تم حذف السجل بنجاح', 'success')
    return redirect(url_for('admin_seats'))

@app.route('/admin/seats/edit/<civil_id>', methods=['GET', 'POST'])
def edit_seat(civil_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    seat = Seat.query.filter_by(civil_id=civil_id).first_or_404()
    main_committees = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة']
    sub_committees = [str(i) for i in range(1, 11)]
    if request.method == 'POST':
        # حفظ البيانات القديمة قبل التعديل
        old_data = {
            'civil_id': seat.civil_id,
            'name': seat.name,
            'seat_number': seat.seat_number,
            'main_committee': seat.main_committee,
            'sub_committee': seat.sub_committee,
            'location': seat.location
        }
        
        seat.name = request.form.get('name')
        seat.seat_number = request.form.get('seat_number')
        seat.main_committee = request.form.get('main_committee')
        seat.sub_committee = request.form.get('sub_committee')
        seat.location = request.form.get('location')
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='تعديل',
            table_name='seats',
            record_id=civil_id,
            old_data=old_data,
            new_data={
                'civil_id': seat.civil_id,
                'name': seat.name,
                'seat_number': seat.seat_number,
                'main_committee': seat.main_committee,
                'sub_committee': seat.sub_committee,
                'location': seat.location
            },
            description=f'تم تعديل بيانات رقم الجلوس للطالب: {seat.name}'
        )
        
        flash('تم تعديل بيانات السجل بنجاح', 'success')
        return redirect(url_for('admin_seats'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('edit_seat.html', seat=seat, main_committees=main_committees, sub_committees=sub_committees, school_settings=school_settings, current_year=current_year)

@app.route('/admin/news', methods=['GET', 'POST'])
def admin_news():
    if 'role' not in session or (session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']):
        return redirect(url_for('login'))
    if request.method == 'POST':
        title = request.form.get('title')
        details = request.form.get('details')
        
        # تنظيف محتوى HTML لمنع XSS
        if details:
            details = clean_html_content(details)
        
        date = get_kuwait_time().strftime('%Y-%m-%d')
        image_file = request.files.get('image')
        image_filename = None
        
        if image_file and image_file.filename:
            image_filename = save_uploaded_image(image_file, 'news')
        
        news = News(title=title, details=details, image=image_filename, date=date)
        db.session.add(news)
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='إضافة',
            table_name='news',
            record_id=str(news.id),
            new_data={
                'id': news.id,
                'title': title,
                'details': details,
                'image': image_filename,
                'date': date
            },
            description=f'تم إضافة خبر جديد: {title}'
        )
        
        flash('تم إضافة الخبر بنجاح', 'success')
        return redirect(url_for('admin_news'))
    news_list = News.query.order_by(News.id.desc()).all()
    current_date = get_kuwait_time().strftime('%Y-%m-%d')
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_news.html', news_list=news_list, current_date=current_date, school_settings=school_settings, current_year=current_year)

@app.route('/admin/news/delete/<int:news_id>', methods=['POST'])
def delete_news(news_id):
    if 'role' not in session or (session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']):
        return redirect(url_for('login'))
    news = News.query.get_or_404(news_id)
    
    # حفظ بيانات الخبر قبل الحذف
    news_data = {
        'id': news.id,
        'title': news.title,
        'details': news.details,
        'image': news.image,
        'date': news.date
    }
    
    db.session.delete(news)
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='news',
        record_id=str(news_id),
        old_data=news_data,
        description=f'تم حذف الخبر: {news_data["title"]}'
    )
    
    flash('تم حذف الخبر بنجاح', 'success')
    return redirect(url_for('admin_news'))

@app.route('/admin/news/delete_all', methods=['POST'])
def delete_all_news():
    if 'role' not in session or (session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']):
        return redirect(url_for('login'))
    
    try:
        # حذف جميع الأخبار من قاعدة البيانات
        deleted = News.query.delete()
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='حذف',
            table_name='news',
            description=f'تم حذف جميع الأخبار ({deleted} خبر)'
        )
        
        flash('تم حذف جميع الأخبار بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash('حدث خطأ أثناء حذف الأخبار', 'danger')
    
    return redirect(url_for('admin_news'))

@app.route('/admin/news/edit/<int:news_id>', methods=['GET', 'POST'])
def edit_news(news_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    news = News.query.get_or_404(news_id)
    if request.method == 'POST':
        # حفظ البيانات القديمة قبل التعديل
        old_data = {
            'id': news.id,
            'title': news.title,
            'details': news.details,
            'image': news.image,
            'date': news.date
        }
        
        news.title = request.form.get('title')
        details = request.form.get('details')
        
        # تنظيف محتوى HTML لمنع XSS
        if details:
            details = clean_html_content(details)
        
        news.details = details
        news.date = request.form.get('date')
        image_file = request.files.get('image')
        if image_file and image_file.filename:
            image_filename = save_uploaded_image(image_file, 'news')
            news.image = image_filename
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='تعديل',
            table_name='news',
            record_id=str(news_id),
            old_data=old_data,
            new_data={
                'id': news.id,
                'title': news.title,
                'details': news.details,
                'image': news.image,
                'date': news.date
            },
            description=f'تم تعديل الخبر: {news.title}'
        )
        
        flash('تم تعديل الخبر بنجاح', 'success')
        return redirect(url_for('admin_news'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('edit_news.html', news=news, school_settings=school_settings, current_year=current_year)

@app.route('/news_all')
def news_all():
    news_list = News.query.order_by(News.id.desc()).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('news_all.html', news_list=news_list, school_settings=school_settings, current_year=current_year)

@app.route('/news/<int:news_id>')
def news_detail(news_id):
    news = News.query.get_or_404(news_id)
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('news_detail.html', news=news, school_settings=school_settings, current_year=current_year)

@app.route('/assets/images/news/<filename>')
def news_image(filename):
    return send_from_directory('assets/images/news', filename)

@app.route('/assets/images/stars/<filename>')
def stars_image(filename):
    return send_from_directory('assets/images/stars', filename)

@app.route('/api/upload_editor_image', methods=['POST'])
def upload_editor_image():
    """رفع صورة من محرر النصوص الغني"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'error': 'غير مصرح'}), 403
    
    try:
        if 'image' not in request.files:
            return jsonify({'error': 'لم يتم اختيار ملف'}), 400
        
        file = request.files['image']
        if file.filename == '':
            return jsonify({'error': 'لم يتم اختيار ملف'}), 400
        
        # التحقق من نوع الملف
        allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
        if not file.filename.lower().endswith(tuple('.' + ext for ext in allowed_extensions)):
            return jsonify({'error': 'نوع الملف غير مسموح'}), 400
        
        # التحقق من حجم الملف (5MB كحد أقصى)
        if len(file.read()) > 5 * 1024 * 1024:
            file.seek(0)  # إعادة تعيين المؤشر
            return jsonify({'error': 'حجم الملف كبير جداً (الحد الأقصى 5MB)'}), 400
        
        file.seek(0)  # إعادة تعيين المؤشر
        
        # حفظ الصورة
        filename = save_uploaded_image(file, 'news')
        if filename:
            image_url = url_for('news_image', filename=filename)
            return jsonify({
                'success': True,
                'url': image_url,
                'filename': filename
            })
        else:
            return jsonify({'error': 'فشل في حفظ الصورة'}), 500
            
    except Exception as e:
        return jsonify({'error': f'خطأ في الخادم: {str(e)}'}), 500

# ======================== نجوم المدرسة - الإدارة ========================
@app.route('/admin/star_students', methods=['GET', 'POST'])
def admin_star_students():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))

    if request.method == 'POST':
        try:
            grade = request.form.get('grade')
            section = request.form.get('section')
            student_name = request.form.get('student_name')
            achievement_type_input = request.form.get('achievement_type')
            achievement_description = request.form.get('achievement_description')
            achievement_date_str = request.form.get('achievement_date')
            display_duration = request.form.get('display_duration')

            if not all([grade, section, student_name, achievement_type_input, achievement_description, achievement_date_str, display_duration]):
                flash('يرجى ملء جميع الحقول المطلوبة', 'danger')
                return redirect(url_for('admin_star_students'))

            # تحويل نوع التميز لقيمة عربية قبل الحفظ
            ACHIEVEMENT_TYPES = {
                'academic': 'التميز الأكاديمي',
                'sport': 'التميز الرياضي',
                'art': 'التميز الفني',
                'behavior': 'التميز في السلوك',
                'activities': 'التميز في الأنشطة',
                'innovation': 'التميز في الابتكار',
                'student_of_month': 'طالب الشهر'
            }
            # قبول كلٍ من القيم الكودية أو العربية من الواجهة
            if achievement_type_input in ACHIEVEMENT_TYPES:
                achievement_type = ACHIEVEMENT_TYPES[achievement_type_input]
            else:
                achievement_type = achievement_type_input  # قد تكون عربية بالفعل
            if achievement_type not in ACHIEVEMENT_TYPES.values():
                flash('نوع التميز غير صالح', 'danger')
                return redirect(url_for('admin_star_students'))

            if display_duration not in {'week', 'month', 'permanent'}:
                flash('مدة العرض غير صالحة', 'danger')
                return redirect(url_for('admin_star_students'))

            # تاريخ الإنجاز
            try:
                achievement_date = datetime.strptime(achievement_date_str, '%Y-%m-%d').date()
            except Exception:
                flash('صيغة التاريخ غير صحيحة', 'danger')
                return redirect(url_for('admin_star_students'))

            # حفظ الصور إن وجدت
            student_photo_filename = None
            certificate_photo_filename = None
            allowed_extensions = {'.jpg', '.jpeg', '.png', '.webp'}

            if 'student_photo' in request.files and request.files['student_photo'].filename:
                f = request.files['student_photo']
                if not any(f.filename.lower().endswith(ext) for ext in allowed_extensions):
                    flash('نوع صورة الطالب غير مسموح', 'danger')
                    return redirect(url_for('admin_star_students'))
                student_photo_filename = save_uploaded_image(f, 'stars')

            if 'certificate_photo' in request.files and request.files['certificate_photo'].filename:
                f = request.files['certificate_photo']
                if not any(f.filename.lower().endswith(ext) for ext in allowed_extensions):
                    flash('نوع صورة الشهادة غير مسموح', 'danger')
                    return redirect(url_for('admin_star_students'))
                certificate_photo_filename = save_uploaded_image(f, 'stars')

            # تجميع الصف والشعبة في نص واحد
            grade_class = f"{grade} - شعبة {section}" if section and section != '-' else grade

            star = StarStudent(
                student_name=student_name,
                grade_class=grade_class,
                achievement_type=achievement_type,  # تُحفظ بالعربية
                achievement_description=clean_html_content(achievement_description),
                achievement_date=achievement_date,
                student_photo=student_photo_filename,
                certificate_photo=certificate_photo_filename,
                display_duration=display_duration,
                status='approved',
                created_by=session.get('name')
            )
            db.session.add(star)
            db.session.commit()

            # إرسال تنبيه للطالب
            try:
                # البحث عن الطالب في قاعدة البيانات
                student = Student.query.filter_by(name=student_name, grade=grade, section=section).first()
                if student:
                    notification_title = "🎉 تم إضافتك إلى نجوم المدرسة!"
                    notification_message = f"""
                    مبروك! تم إضافتك إلى قائمة نجوم المدرسة
                    
                    نوع التميز: {achievement_type}
                    الصف: {grade} - شعبة {section}
                    تاريخ التكريم: {achievement_date}
                    
                    يمكنك مشاهدة ملفك الشخصي في صفحة "نجوم المدرسة"
                    """
                    create_student_notification(
                        student.civil_id,
                        'star_added',
                        notification_title,
                        notification_message
                    )
            except Exception as e:
                print(f"خطأ في إرسال التنبيه: {str(e)}")

            log_activity(
                operation_type='إضافة',
                table_name='star_student',
                record_id=star.id,
                new_data={
                    'student_name': student_name,
                    'grade_class': grade_class,
                    'achievement_type': achievement_type,
                    'display_duration': display_duration
                },
                description=f"تم إضافة نجم: {student_name}"
            )

            flash('تم إرسال بيانات الطالب المتميز للمراجعة', 'success')
            return redirect(url_for('admin_star_students'))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ: {str(e)}', 'danger')
            return redirect(url_for('admin_star_students'))

    # GET مع فلاتر
    grade = request.args.get('grade', '').strip()
    achievement_type_code = request.args.get('type', '').strip()
    duration = request.args.get('duration', 'all').strip()
    search_q = request.args.get('q', '').strip()

    ACHIEVEMENT_TYPES = {
        'academic': 'التميز الأكاديمي',
        'sport': 'التميز الرياضي',
        'art': 'التميز الفني',
        'behavior': 'التميز في السلوك',
        'activities': 'التميز في الأنشطة',
        'innovation': 'التميز في الابتكار',
        'student_of_month': 'طالب الشهر'
    }

    q = StarStudent.query
    if grade:
        q = q.filter(StarStudent.grade_class.contains(grade))
    if achievement_type_code:
        arabic_value = ACHIEVEMENT_TYPES.get(achievement_type_code, achievement_type_code)
        q = q.filter(or_(StarStudent.achievement_type == arabic_value,
                         StarStudent.achievement_type == achievement_type_code))

    all_candidates = q.order_by(StarStudent.id.desc()).all()

    # احترام مدة العرض
    visible_candidates = []
    for s in all_candidates:
        # في صفحة الإدارة، نظهر الكل افتراضياً، لكن عند اختيار week/month نطبق النافذة الزمنية
        if duration in {'week', 'month'}:
            visible_candidates.append(s)
        else:
            visible_candidates.append(s)

    if duration in {'week', 'month'}:
        from datetime import timedelta as _td
        days = 7 if duration == 'week' else 30
        cutoff = get_kuwait_time().date() - _td(days=days)
        stars = [s for s in visible_candidates if (s.achievement_date and s.achievement_date >= cutoff)]
    else:
        stars = visible_candidates

    # البحث بالاسم
    if search_q:
        def normalize(text):
            return text.replace('أ','ا').replace('إ','ا').replace('آ','ا').replace('ة','ه').replace('ى','ي').strip().lower()
        norm = normalize(search_q)
        stars = [s for s in stars if norm in normalize(s.student_name)]

    # قوائم الصفوف والشعب من جدول الطلاب
    grades = [row[0] for row in db.session.query(Student.grade).distinct().all()]
    sections = [row[0] for row in db.session.query(Student.section).distinct().all()]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_star_students.html', stars=stars, grades=grades, sections=sections, school_settings=school_settings, current_year=current_year, query_params={'grade': grade, 'type': achievement_type_code, 'duration': duration, 'q': search_q})

@app.route('/admin/star_students/approve/<int:star_id>', methods=['POST'])
def approve_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    old_status = star.status
    star.status = 'approved'
    db.session.commit()
    log_activity('تعديل', 'star_student', record_id=star.id, old_data={'status': old_status}, new_data={'status': 'approved'}, description=f'اعتماد نجم: {star.student_name}')
    flash('تم اعتماد النجم', 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/reject/<int:star_id>', methods=['POST'])
def reject_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    old_status = star.status
    star.status = 'rejected'
    db.session.commit()
    log_activity('تعديل', 'star_student', record_id=star.id, old_data={'status': old_status}, new_data={'status': 'rejected'}, description=f'رفض نجم: {star.student_name}')
    flash('تم رفض النجم', 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/delete/<int:star_id>', methods=['POST'])
def delete_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    db.session.delete(star)
    db.session.commit()
    log_activity('حذف', 'star_student', record_id=star_id, description='حذف سجل نجم')
    flash('تم حذف السجل', 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/delete_all', methods=['POST'])
def delete_all_star_students():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    StarStudent.query.delete()
    db.session.commit()
    log_activity('حذف', 'star_student', description='حذف جميع سجلات نجوم المدرسة')
    flash('تم حذف جميع السجلات', 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/suspend/<int:star_id>', methods=['POST'])
def suspend_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    old_status = star.status
    star.status = 'suspended'
    db.session.commit()
    log_activity('تعديل', 'star_student', record_id=star.id, old_data={'status': old_status}, new_data={'status': 'suspended'}, description=f'تعليق عرض النجم: {star.student_name}')
    flash('تم تعليق عرض الطالب', 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/toggle/<int:star_id>', methods=['POST'])
def toggle_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    old_status = star.status
    if star.status == 'suspended':
        star.status = 'approved'
        msg = 'تم إعادة تفعيل عرض الطالب'
    else:
        star.status = 'suspended'
        msg = 'تم تعليق عرض الطالب'
    db.session.commit()
    log_activity('تعديل', 'star_student', record_id=star.id, old_data={'status': old_status}, new_data={'status': star.status}, description=f'تبديل حالة عرض النجم: {star.student_name} -> {star.status}')
    flash(msg, 'success')
    return redirect(url_for('admin_star_students'))

@app.route('/admin/star_students/edit/<int:star_id>', methods=['GET', 'POST'])
def edit_star_student(star_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    star = StarStudent.query.get_or_404(star_id)
    if request.method == 'POST':
        try:
            grade = request.form.get('grade')
            section = request.form.get('section')
            student_name = request.form.get('student_name')
            achievement_type_input = request.form.get('achievement_type')
            achievement_description = request.form.get('achievement_description')
            achievement_date_str = request.form.get('achievement_date')
            display_duration = request.form.get('display_duration')

            ACHIEVEMENT_TYPES = {
                'academic': 'التميز الأكاديمي',
                'sport': 'التميز الرياضي',
                'art': 'التميز الفني',
                'behavior': 'التميز في السلوك',
                'activities': 'التميز في الأنشطة',
                'innovation': 'التميز في الابتكار',
                'student_of_month': 'طالب الشهر'
            }
            if achievement_type_input in ACHIEVEMENT_TYPES:
                achievement_type = ACHIEVEMENT_TYPES[achievement_type_input]
            else:
                achievement_type = achievement_type_input

            try:
                achievement_date = datetime.strptime(achievement_date_str, '%Y-%m-%d').date()
            except Exception:
                flash('صيغة التاريخ غير صحيحة', 'danger')
                return redirect(url_for('edit_star_student', star_id=star_id))

            # تحديث الصور إن وجدت
            allowed_extensions = {'.jpg', '.jpeg', '.png', '.webp'}
            
            # معالجة صورة الطالب
            if 'student_photo' in request.files and request.files['student_photo'].filename:
                f = request.files['student_photo']
                if any(f.filename.lower().endswith(ext) for ext in allowed_extensions):
                    star.student_photo = save_uploaded_image(f, 'stars')
            elif request.form.get('remove_student_photo') == 'true':
                # حذف الصورة الحالية
                if star.student_photo:
                    try:
                        old_photo_path = os.path.join('assets', 'images', 'stars', star.student_photo)
                        if os.path.exists(old_photo_path):
                            os.remove(old_photo_path)
                    except Exception as e:
                        print(f"خطأ في حذف الصورة القديمة: {str(e)}")
                star.student_photo = None
            
            # معالجة صورة الشهادة
            if 'certificate_photo' in request.files and request.files['certificate_photo'].filename:
                f = request.files['certificate_photo']
                if any(f.filename.lower().endswith(ext) for ext in allowed_extensions):
                    star.certificate_photo = save_uploaded_image(f, 'stars')
            elif request.form.get('remove_certificate_photo') == 'true':
                # حذف الصورة الحالية
                if star.certificate_photo:
                    try:
                        old_photo_path = os.path.join('assets', 'images', 'stars', star.certificate_photo)
                        if os.path.exists(old_photo_path):
                            os.remove(old_photo_path)
                    except Exception as e:
                        print(f"خطأ في حذف الصورة القديمة: {str(e)}")
                star.certificate_photo = None

            old_data = {
                'student_name': star.student_name,
                'grade_class': star.grade_class,
                'achievement_type': star.achievement_type,
                'achievement_description': star.achievement_description,
                'achievement_date': str(star.achievement_date),
                'display_duration': star.display_duration
            }

            grade_class = f"{grade} - شعبة {section}" if section and section != '-' else grade
            star.student_name = student_name
            star.grade_class = grade_class
            star.achievement_type = achievement_type
            star.achievement_description = clean_html_content(achievement_description)
            star.achievement_date = achievement_date
            star.display_duration = display_duration
            db.session.commit()

            log_activity('تعديل', 'star_student', record_id=star.id, old_data=old_data, new_data={
                'student_name': star.student_name,
                'grade_class': star.grade_class,
                'achievement_type': star.achievement_type,
                'display_duration': star.display_duration
            }, description=f'تعديل نجم: {star.student_name}')

            flash('تم تحديث بيانات النجم', 'success')
            return redirect(url_for('admin_star_students'))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ: {str(e)}', 'danger')
            return redirect(url_for('edit_star_student', star_id=star_id))

    # GET
    stars = StarStudent.query.order_by(StarStudent.id.desc()).all()
    grades = [row[0] for row in db.session.query(Student.grade).distinct().all()]
    sections = [row[0] for row in db.session.query(Student.section).distinct().all()]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_star_students.html', stars=stars, grades=grades, sections=sections, edit_star=star, school_settings=school_settings, current_year=current_year)

@app.route('/api/students_by_class')
def api_students_by_class():
    grade = request.args.get('grade', '')
    section = request.args.get('section', '')
    if not grade:
        return jsonify([])
    query = Student.query.filter_by(grade=grade)
    if section:
        query = query.filter_by(section=section)
    students = query.order_by(Student.name.asc()).all()
    return jsonify([s.name for s in students])

# ======================== نجوم المدرسة - العرض العام ========================
@app.route('/stars')
def stars_public():
    grade = request.args.get('grade', '').strip()
    achievement_type_code = request.args.get('type', '').strip()
    duration = request.args.get('duration', 'all').strip()
    search_q = request.args.get('q', '').strip()
    page = max(int(request.args.get('page', 1)), 1)
    per_page = 12

    # خريطة الأنواع (كود -> عربي)
    ACHIEVEMENT_TYPES = {
        'academic': 'التميز الأكاديمي',
        'sport': 'التميز الرياضي',
        'art': 'التميز الفني',
        'behavior': 'التميز في السلوك',
        'activities': 'التميز في الأنشطة',
        'innovation': 'التميز في الابتكار',
        'student_of_month': 'طالب الشهر'
    }

    q = StarStudent.query.filter(StarStudent.status == 'approved')
    if grade:
        q = q.filter(StarStudent.grade_class.contains(grade))
    if achievement_type_code:
        arabic_value = ACHIEVEMENT_TYPES.get(achievement_type_code, achievement_type_code)
        # دعم السجلات القديمة التي قد تكون مخزنة بالكود الإنجليزي
        q = q.filter(or_(StarStudent.achievement_type == arabic_value,
                         StarStudent.achievement_type == achievement_type_code))

    all_candidates = q.order_by(StarStudent.achievement_date.desc()).all()

    # أولاً: احترام مدة العرض لضمان عدم ظهور سجلات منتهية الصلاحية
    visible_candidates = []
    for s in all_candidates:
        if s.display_duration == 'permanent' or s.is_visible_now():
            visible_candidates.append(s)

    # ثانياً: تطبيق فلتر الفترة الزمنية كنافذة وقتية بناءً على achievement_date
    if duration in {'week', 'month'}:
        from datetime import timedelta as _td
        days = 7 if duration == 'week' else 30
        cutoff = get_kuwait_time().date() - _td(days=days)
        stars_list = [s for s in visible_candidates if (s.achievement_date and s.achievement_date >= cutoff)]
    else:
        stars_list = visible_candidates

    # البحث بالاسم
    if search_q:
        norm = search_q.strip().lower()
        # تبسيط التطبيع ليتماشى مع العربية بدون تشكيل وفروقات
        def normalize(s):
            return s.replace('أ', 'ا').replace('إ', 'ا').replace('آ', 'ا').replace('ة', 'ه').replace('ى', 'ي').replace('\u064b','').replace('\u064c','').replace('\u064d','').replace('\u064e','').replace('\u064f','').replace('\u0650','').replace('\u0651','').replace('\u0652','').strip().lower()
        stars_list = [s for s in stars_list if normalize(norm) in normalize(s.student_name)]

    total = len(stars_list)
    start = (page - 1) * per_page
    end = start + per_page
    stars_page = stars_list[start:end]

    grades = [row[0] for row in db.session.query(Student.grade).distinct().all()]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('star_students.html', stars=stars_page, total=total, page=page, per_page=per_page, grades=grades, school_settings=school_settings, current_year=current_year, query_params={'grade': grade, 'type': achievement_type_code, 'duration': duration, 'q': search_q})

@app.route('/stars/like/<int:star_id>', methods=['POST'])
def like_star(star_id):
    star = StarStudent.query.get_or_404(star_id)
    cookie_key = f'star_like_{star_id}'
    if request.cookies.get(cookie_key):
        return jsonify({'success': False, 'likes': star.likes, 'message': 'تم تسجيل إعجابك مسبقاً'}), 200
    star.likes = (star.likes or 0) + 1
    db.session.commit()
    resp = jsonify({'success': True, 'likes': star.likes})
    expires = get_kuwait_time() + timedelta(days=365)
    resp.set_cookie(cookie_key, '1', expires=expires)
    return resp

@app.route('/stars/certificate/<int:star_id>')
def star_certificate(star_id):
    """عرض شهادة تقدير للطالب"""
    star = StarStudent.query.get_or_404(star_id)
    school_settings = get_school_settings()
    return render_template('star_certificate.html', star=star, school_settings=school_settings)

@app.route('/student/notification/read/<int:notification_id>', methods=['POST'])
def mark_notification_read(notification_id):
    """تحديث حالة قراءة التنبيه"""
    if 'student_civil_id' not in session:
        return jsonify({'success': False, 'message': 'غير مصرح'}), 401
    
    try:
        notification = StudentNotification.query.filter_by(
            id=notification_id,
            student_civil_id=session['student_civil_id']
        ).first()
        
        if notification:
            notification.is_read = True
            db.session.commit()
            return jsonify({'success': True, 'message': 'تم تحديث حالة التنبيه'})
        else:
            return jsonify({'success': False, 'message': 'التنبيه غير موجود'}), 404
            
    except Exception as e:
        return jsonify({'success': False, 'message': f'خطأ: {str(e)}'}), 500

@app.route('/assets/images/<filename>')
def school_image(filename):
    return send_from_directory('assets/images', filename)

@app.route('/assets/images/students/<filename>')
def students_image(filename):
    return send_from_directory('assets/images/students', filename)

@app.route('/assets/materials/<filename>')
def material_file(filename):
    return send_from_directory('assets/materials', filename)

@app.route('/assets/js/<path:filename>')
def serve_js_asset(filename):
    return send_from_directory('assets/js', filename)

# ======================== انتخابات مجلس الطلبة - المشرف ========================
@app.route('/admin/elections', methods=['GET', 'POST'])
def admin_elections_dashboard():
    if 'role' not in session or session.get('role') not in ['مشرف', 'مدير', 'مشرف محتوى']:
        return redirect(url_for('login'))

    election = get_or_create_current_election()

    # إضافة مرشح جديد
    if request.method == 'POST' and request.form.get('action') == 'add_candidate':
        try:
            grade = request.form.get('grade', '').strip()
            section = request.form.get('section', '').strip()
            student_name = request.form.get('student_name', '').strip()
            description = request.form.get('description', '').strip()
            # جلب الطالب لإحضار الرقم المدني
            student = Student.query.filter_by(name=student_name, grade=grade, section=section).first()
            if not student:
                flash('لا يوجد طالب مطابق للاسم/الصف/الشعبة', 'danger')
                return redirect(url_for('admin_elections_dashboard'))

            photo_filename = None
            if 'photo' in request.files and request.files['photo'].filename:
                f = request.files['photo']
                photo_filename = save_uploaded_image(f, 'students')

            candidate = StudentCouncilCandidate(
                election_id=election.id,
                student_civil_id=student.civil_id,
                student_name=student.name,
                grade=student.grade,
                section=student.section,
                photo=photo_filename,
                description=description
            )
            db.session.add(candidate)
            db.session.commit()
            log_activity('إضافة', 'student_council_candidate', record_id=candidate.id, new_data={
                'student_name': candidate.student_name,
                'grade': grade,
                'section': section
            }, description='إضافة مرشح لانتخابات مجلس الطلبة')
            flash('تمت إضافة المرشح بنجاح', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء الإضافة: {str(e)}', 'danger')
        return redirect(url_for('admin_elections_dashboard'))

    # تحديث إعدادات التصويت
    if request.method == 'POST' and request.form.get('action') == 'update_settings':
        try:
            start_date = request.form.get('start_date')
            end_date = request.form.get('end_date')
            status = request.form.get('status')
            election.start_date = datetime.strptime(start_date, '%Y-%m-%dT%H:%M') if start_date else None
            election.end_date = datetime.strptime(end_date, '%Y-%m-%dT%H:%M') if end_date else None
            election.status = status
            db.session.commit()
            log_activity('تعديل', 'student_council_election', record_id=election.id, new_data={
                'start_date': start_date, 'end_date': end_date, 'status': status
            }, description='تحديث إعدادات انتخابات مجلس الطلبة')
            flash('تم تحديث الإعدادات', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'خطأ أثناء تحديث الإعدادات: {str(e)}', 'danger')
        return redirect(url_for('admin_elections_dashboard'))

    # بدء انتخابات جديدة: مسح كل البيانات المرتبطة
    if request.method == 'POST' and request.form.get('action') == 'reset_elections':
        try:
            # حذف البيانات بالترتيب الصحيح لتجنب مشاكل القيود الخارجية
            # 1. حذف الأصوات أولاً (لأنها تعتمد على المرشحين)
            StudentCouncilVote.query.delete()
            
            # 2. حذف المرشحين (لأنهم يعتمدون على دورات الانتخابات)
            StudentCouncilCandidate.query.delete()
            
            # 3. حذف دورات الانتخابات
            StudentCouncilElection.query.delete()
            
            db.session.commit()
            try:
                log_activity('حذف', 'student_council_vote', description='مسح جميع سجلات أصوات مجلس الطلبة')
                log_activity('حذف', 'student_council_candidate', description='مسح جميع مرشحي مجلس الطلبة')
                log_activity('حذف', 'student_council_election', description='مسح جميع دورات انتخابات مجلس الطلبة')
            except Exception:
                pass
            # ملاحظة: سيتم إنشاء دورة انتخابية جديدة تلقائياً عند إعادة تحميل الصفحة
            # عبر دالة get_or_create_current_election()
            flash('تم بدء انتخابات جديدة وتم مسح جميع البيانات السابقة.', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء مسح البيانات: {str(e)}', 'danger')
        return redirect(url_for('admin_elections_dashboard'))

    # حذف/تعديل مرشح
    if request.method == 'POST' and request.form.get('action') == 'delete_candidate':
        try:
            candidate_id = int(request.form.get('candidate_id'))
            cand = StudentCouncilCandidate.query.get_or_404(candidate_id)
            db.session.delete(cand)
            db.session.commit()
            log_activity('حذف', 'student_council_candidate', record_id=candidate_id, description='حذف مرشح')
            flash('تم حذف المرشح', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'خطأ أثناء حذف المرشح: {str(e)}', 'danger')
        return redirect(url_for('admin_elections_dashboard'))

    # تعديل صورة/وصف المرشح
    if request.method == 'POST' and request.form.get('action') == 'edit_candidate':
        try:
            candidate_id = int(request.form.get('candidate_id'))
            cand = StudentCouncilCandidate.query.get_or_404(candidate_id)
            # تحديث الوصف
            cand.description = request.form.get('description')
            # تحديث الصورة إن وُجد ملف
            if 'photo' in request.files and request.files['photo'].filename:
                photo_file = request.files['photo']
                new_filename = save_uploaded_image(photo_file, 'students')
                cand.photo = new_filename
            db.session.commit()
            log_activity('تعديل', 'student_council_candidate', record_id=candidate_id, new_data={
                'description': cand.description,
                'photo': cand.photo
            }, description='تعديل بيانات ترشيح: الصورة/الوصف')
            flash('تم تعديل بيانات المرشح', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'خطأ أثناء تعديل بيانات المرشح: {str(e)}', 'danger')
        return redirect(url_for('admin_elections_dashboard'))

    candidates = StudentCouncilCandidate.query.filter_by(election_id=election.id).all()
    # ترتيب حسب الأصوات
    candidates_sorted = sorted(candidates, key=lambda c: c.votes_count, reverse=True)

    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    grades = [row[0] for row in db.session.query(Student.grade).distinct().all()]
    sections = [row[0] for row in db.session.query(Student.section).distinct().all()]
    return render_template('admin_elections.html', election=election, candidates=candidates_sorted, grades=grades, sections=sections, school_settings=school_settings, current_year=current_year)


@app.route('/admin/elections/export/<fmt>')
def export_election_results(fmt):
    if 'role' not in session or session.get('role') not in ['مشرف', 'مدير', 'مشرف محتوى']:
        return redirect(url_for('login'))
    election = get_or_create_current_election()
    candidates = StudentCouncilCandidate.query.filter_by(election_id=election.id).all()
    rows = []
    for c in candidates:
        rows.append({
            'المرشح': c.student_name,
            'الصف': c.grade,
            'الشعبة': c.section,
            'عدد الأصوات': c.votes_count
        })
    df = pd.DataFrame(rows)
    if fmt == 'excel':
        output = io.BytesIO()
        with pd.ExcelWriter(output, engine='openpyxl') as writer:
            df.to_excel(writer, index=False, sheet_name='نتائج الانتخابات')
        output.seek(0)
        return send_file(output, as_attachment=True, download_name='election_results.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    elif fmt == 'pdf':
        # تصدير PDF مبسط باستخدام reportlab
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
        from reportlab.lib.units import cm
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        textobject = c.beginText(2*cm, 28*cm)
        textobject.setFont('Helvetica', 12)
        textobject.textLine('نتائج انتخابات مجلس الطلبة')
        textobject.textLine('')
        for _, row in df.iterrows():
            textobject.textLine(f"{row['المرشح']} - الصف {row['الصف']} - الشعبة {row['الشعبة']} - الأصوات: {row['عدد الأصوات']}")
        c.drawText(textobject)
        c.showPage()
        c.save()
        buf.seek(0)
        return send_file(buf, as_attachment=True, download_name='election_results.pdf', mimetype='application/pdf')
    else:
        flash('صيغة غير مدعومة', 'danger')
        return redirect(url_for('admin_elections_dashboard'))


# ======================== انتخابات مجلس الطلبة - الطالب ========================
@app.route('/student/elections', methods=['GET', 'POST'])
def student_elections():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    election = get_or_create_current_election()
    voter = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not voter:
        return redirect(url_for('student_login'))

    # إرسال التصويت
    if request.method == 'POST' and request.form.get('action') == 'vote':
        if not election.is_open():
            flash('التصويت غير مفتوح حالياً', 'danger')
            return redirect(url_for('student_elections'))
        try:
            candidate_id = int(request.form.get('candidate_id'))
            # منع التصويت المكرر
            existing = StudentCouncilVote.query.filter_by(election_id=election.id, voter_civil_id=voter.civil_id).first()
            if existing:
                flash('لقد قمت بالتصويت مسبقاً', 'warning')
                return redirect(url_for('student_elections'))
            vote = StudentCouncilVote(
                election_id=election.id,
                candidate_id=candidate_id,
                voter_civil_id=voter.civil_id,
                voter_name=voter.name,
                voter_grade=voter.grade,
                voter_section=voter.section
            )
            db.session.add(vote)
            db.session.commit()
            flash('تم تسجيل صوتك بنجاح', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء تسجيل التصويت: {str(e)}', 'danger')
        return redirect(url_for('student_elections'))

    candidates = StudentCouncilCandidate.query.filter_by(election_id=election.id).all()
    # لعرض النتيجة الفورية
    total_votes = StudentCouncilVote.query.filter_by(election_id=election.id).count() or 1
    results = [
        {'id': c.id, 'name': c.student_name, 'grade': c.grade, 'section': c.section, 'photo': c.photo, 'description': c.description or '', 'votes': c.votes_count, 'percent': round((c.votes_count / total_votes) * 100, 1)}
        for c in sorted(candidates, key=lambda c: c.votes_count, reverse=True)
    ]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_elections.html', election=election, voter=voter, results=results, school_settings=school_settings, current_year=current_year)


# ======================== انتخابات مجلس الطلبة - المعلم ========================
@app.route('/user/elections')
def teacher_elections_results():
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    election = get_or_create_current_election()
    candidates = StudentCouncilCandidate.query.filter_by(election_id=election.id).all()
    candidates_sorted = sorted(candidates, key=lambda c: c.votes_count, reverse=True)
    results = [{'name': c.student_name, 'grade': c.grade, 'section': c.section, 'votes': c.votes_count} for c in candidates_sorted]
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('teacher_elections.html', election=election, results=results, school_settings=school_settings, current_year=current_year)

@app.route('/admin/observers', methods=['GET', 'POST'])
def admin_observers():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    subjects = sorted(set(u.subject for u in User.query.all() if u.subject and u.subject.strip() != '-'))
    if request.method == 'POST':
        civil_id = request.form.get('civil_id')
        name = request.form.get('name')
        subject = request.form.get('subject')
        assignment = request.form.get('assignment')
        main_committee = request.form.get('main_committee')
        main_committee_other = request.form.get('main_committee_other')
        sub_committee = request.form.get('sub_committee')
        location = request.form.get('location')
        day = request.form.get('day')
        date = request.form.get('date')
        # معالجة اختيار أخرى في اللجنة الرئيسية فقط
        if main_committee == '__other__':
            if main_committee_other and main_committee_other.strip():
                main_committee = main_committee_other.strip()
            else:
                flash('يجب إدخال اللجنة الرئيسية الجديدة عند اختيار "أخرى..."', 'danger')
                return redirect(url_for('admin_observers'))
        if len(civil_id) != 12 or not civil_id.isdigit():
            flash('الرقم المدني يجب أن يكون 12 رقمًا', 'danger')
        elif Observer.query.filter_by(civil_id=civil_id, date=date).first():
            flash('يوجد ملاحظ مسجل بهذا الرقم المدني في نفس التاريخ بالفعل', 'danger')
        elif not subject or not subject.strip():
            flash('يجب إدخال المادة', 'danger')
        elif not assignment or not assignment.strip():
            flash('يجب إدخال التكليف', 'danger')
        elif not main_committee or not main_committee.strip():
            flash('يجب اختيار أو إدخال اللجنة الرئيسية', 'danger')
        else:
            observer = Observer(
                civil_id=civil_id, name=name, subject=subject, assignment=assignment,
                main_committee=main_committee, sub_committee=sub_committee,
                location=location, day=day, date=date
            )
            db.session.add(observer)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='observers',
                record_id=str(observer.id),
                new_data={
                    'id': observer.id,
                    'civil_id': civil_id,
                    'name': name,
                    'subject': subject,
                    'assignment': assignment,
                    'main_committee': main_committee,
                    'sub_committee': sub_committee,
                    'location': location,
                    'day': day,
                    'date': date
                },
                description=f'تم إضافة ملاحظ جديد: {name}'
            )
            
            flash('تمت إضافة الملاحظ بنجاح', 'success')
        return redirect(url_for('admin_observers'))
    observers = Observer.query.order_by(Observer.id.desc()).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_observers.html', observers=observers, subjects=subjects, school_settings=school_settings, current_year=current_year)

@app.route('/admin/observers/edit/<int:observer_id>', methods=['GET', 'POST'])
def edit_observer(observer_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    observer = Observer.query.get_or_404(observer_id)
    subjects = sorted(set(u.subject for u in User.query.all() if u.subject and u.subject.strip() != '-'))
    if request.method == 'POST':
        # حفظ البيانات القديمة قبل التعديل
        old_data = {
            'id': observer.id,
            'civil_id': observer.civil_id,
            'name': observer.name,
            'subject': observer.subject,
            'assignment': observer.assignment,
            'main_committee': observer.main_committee,
            'sub_committee': observer.sub_committee,
            'location': observer.location,
            'day': observer.day,
            'date': observer.date
        }
        
        observer.civil_id = request.form.get('civil_id')
        observer.name = request.form.get('name')
        observer.subject = request.form.get('subject')
        observer.assignment = request.form.get('assignment')
        observer.main_committee = request.form.get('main_committee')
        observer.sub_committee = request.form.get('sub_committee')
        observer.location = request.form.get('location')
        observer.day = request.form.get('day')
        observer.date = request.form.get('date')
        
        # التحقق من عدم وجود تضارب مع ملاحظ آخر بنفس الرقم المدني والتاريخ
        existing_observer = Observer.query.filter_by(
            civil_id=observer.civil_id, 
            date=observer.date
        ).filter(Observer.id != observer_id).first()
        
        if existing_observer:
            flash('يوجد ملاحظ آخر مسجل بنفس الرقم المدني في نفس التاريخ', 'danger')
            return redirect(url_for('admin_observers'))
        
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='تعديل',
            table_name='observers',
            record_id=str(observer_id),
            old_data=old_data,
            new_data={
                'id': observer.id,
                'civil_id': observer.civil_id,
                'name': observer.name,
                'subject': observer.subject,
                'assignment': observer.assignment,
                'main_committee': observer.main_committee,
                'sub_committee': observer.sub_committee,
                'location': observer.location,
                'day': observer.day,
                'date': observer.date
            },
            description=f'تم تعديل بيانات الملاحظ: {observer.name}'
        )
        
        flash('تم تعديل بيانات الملاحظ بنجاح', 'success')
        return redirect(url_for('admin_observers'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('edit_observer.html', observer=observer, subjects=subjects, school_settings=school_settings, current_year=current_year)

@app.route('/admin/observers/delete/<int:observer_id>', methods=['POST'])
def delete_observer(observer_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    observer = Observer.query.get_or_404(observer_id)
    
    # حفظ بيانات الملاحظ قبل الحذف
    observer_data = {
        'id': observer.id,
        'civil_id': observer.civil_id,
        'name': observer.name,
        'subject': observer.subject,
        'assignment': observer.assignment,
        'main_committee': observer.main_committee,
        'sub_committee': observer.sub_committee,
        'location': observer.location,
        'day': observer.day,
        'date': observer.date
    }
    
    db.session.delete(observer)
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='observers',
        record_id=str(observer_id),
        old_data=observer_data,
        description=f'تم حذف الملاحظ: {observer_data["name"]}'
    )
    
    flash('تم حذف الملاحظ بنجاح', 'success')
    return redirect(url_for('admin_observers'))

@app.route('/admin/observers/delete_all', methods=['POST'])
def delete_all_observers():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    deleted = Observer.query.delete()
    db.session.commit()
    
    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='observers',
        description=f'تم حذف جميع بيانات الملاحظين ({deleted} سجل)'
    )
    
    flash(f'تم حذف جميع بيانات الملاحظين ({deleted} سجل)', 'success')
    return redirect(url_for('admin_observers'))

@app.route('/admin/observers/upload', methods=['POST'])
def upload_observers():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    file = request.files.get('excel_file')
    if not file:
        flash('يرجى اختيار ملف إكسل', 'danger')
        return redirect(url_for('admin_observers'))
    try:
        df = pd.read_excel(file, engine='openpyxl')
        required_cols = ['الرقم المدني', 'الاسم', 'المادة', 'التكليف', 'اللجنة الرئيسية', 'اللجنة الفرعية', 'موقع اللجنة', 'اليوم', 'التاريخ']
        if not all(col in df.columns for col in required_cols):
            flash('ملف الإكسل يجب أن يحتوي على الأعمدة: ' + ', '.join(required_cols), 'danger')
            return redirect(url_for('admin_observers'))
        
        added = 0
        duplicates = []
        
        for _, row in df.iterrows():
            civil_id = str(row['الرقم المدني']) if pd.notna(row['الرقم المدني']) and str(row['الرقم المدني']).strip() else '-'
            name = str(row['الاسم']) if pd.notna(row['الاسم']) and str(row['الاسم']).strip() else '-'
            subject = str(row['المادة']) if pd.notna(row['المادة']) and str(row['المادة']).strip() else '-'
            assignment = str(row['التكليف']) if pd.notna(row['التكليف']) and str(row['التكليف']).strip() else '-'
            main_committee = str(row['اللجنة الرئيسية']) if pd.notna(row['اللجنة الرئيسية']) and str(row['اللجنة الرئيسية']).strip() else '-'
            sub_committee = str(row['اللجنة الفرعية']) if pd.notna(row['اللجنة الفرعية']) and str(row['اللجنة الفرعية']).strip() else '-'
            location = str(row['موقع اللجنة']) if pd.notna(row['موقع اللجنة']) and str(row['موقع اللجنة']).strip() else '-'
            day = str(row['اليوم']) if pd.notna(row['اليوم']) and str(row['اليوم']).strip() else '-'
            date = str(row['التاريخ']) if pd.notna(row['التاريخ']) and str(row['التاريخ']).strip() else '-'
            
            if len(civil_id) == 12 and civil_id.isdigit():
                # التحقق من وجود تكرار
                existing_observer = Observer.query.filter_by(civil_id=civil_id, date=date).first()
                if existing_observer:
                    duplicates.append({
                        'civil_id': civil_id,
                        'name': name,
                        'subject': subject,
                        'assignment': assignment,
                        'main_committee': main_committee,
                        'sub_committee': sub_committee,
                        'location': location,
                        'day': day,
                        'date': date,
                        'existing_name': existing_observer.name,
                        'existing_subject': existing_observer.subject,
                        'existing_assignment': existing_observer.assignment
                    })
                else:
                    observer = Observer(
                        civil_id=civil_id, name=name, subject=subject, assignment=assignment,
                        main_committee=main_committee, sub_committee=sub_committee,
                        location=location, day=day, date=date
                    )
                    db.session.add(observer)
                    added += 1
        
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='إضافة',
            table_name='observers',
            description=f'تم رفع ملف إكسل وإضافة {added} ملاحظ جديد'
        )
        
        # رسالة النجاح
        if added > 0:
            flash(f'تمت إضافة {added} ملاحظ جديد', 'success')
        elif not duplicates:
            flash('لم يتم إضافة أي ملاحظ جديد - تأكد من صحة البيانات في الملف', 'warning')
        
        # رسالة التكرار إذا وجد
        if duplicates:
            duplicate_report = f'''
            <div dir="rtl" class="my-4">
                <div class="font-bold text-red-700 mb-2">الملاحظين الذين لم يتم إضافتهم بسبب التكرار (نفس الرقم المدني ونفس التاريخ) - عدد التكرارات: {len(duplicates)}:</div>
                <div class="overflow-x-auto">
                    <table class="min-w-[320px] max-w-full bg-white border border-red-300 rounded text-xs md:text-base my-2 text-right">
                        <thead class="bg-red-100">
                            <tr>
                                <th class="px-4 py-2 border-b">الرقم المدني</th>
                                <th class="px-4 py-2 border-b">الاسم في الملف</th>
                                <th class="px-4 py-2 border-b">المادة في الملف</th>
                                <th class="px-4 py-2 border-b">التكليف في الملف</th>
                                <th class="px-4 py-2 border-b">التاريخ</th>
                                <th class="px-4 py-2 border-b">الاسم الموجود</th>
                                <th class="px-4 py-2 border-b">المادة الموجود</th>
                                <th class="px-4 py-2 border-b">التكليف الموجود</th>
                            </tr>
                        </thead>
                        <tbody>
            '''
            for dup in duplicates:
                duplicate_report += f'''
                    <tr>
                        <td class="px-4 py-2 border-b">{dup["civil_id"]}</td>
                        <td class="px-4 py-2 border-b">{dup["name"]}</td>
                        <td class="px-4 py-2 border-b">{dup["subject"]}</td>
                        <td class="px-4 py-2 border-b">{dup["assignment"]}</td>
                        <td class="px-4 py-2 border-b">{dup["date"]}</td>
                        <td class="px-4 py-2 border-b">{dup["existing_name"]}</td>
                        <td class="px-4 py-2 border-b">{dup["existing_subject"]}</td>
                        <td class="px-4 py-2 border-b">{dup["existing_assignment"]}</td>
                    </tr>
                '''
            duplicate_report += '''
                        </tbody>
                    </table>
                </div>
            </div>
            '''
            flash(duplicate_report, 'danger')
        
    except Exception as e:
        flash('حدث خطأ أثناء معالجة الملف: ' + str(e), 'danger')
    return redirect(url_for('admin_observers'))

@app.route('/admin/observers/template')
def observers_template():
    import io
    output = io.BytesIO()
    import pandas as pd
    df = pd.DataFrame(columns=['الرقم المدني', 'الاسم', 'المادة', 'التكليف', 'اللجنة الرئيسية', 'اللجنة الفرعية', 'موقع اللجنة', 'اليوم', 'التاريخ'])
    df.to_excel(output, index=False, engine='openpyxl')
    output.seek(0)
    return send_file(output, as_attachment=True, download_name='observers_template.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/user/note')
def user_note():
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    
    # الحصول على الوقت الحالي في الكويت
    current_time = get_kuwait_time()
    current_date = current_time.strftime('%Y-%m-%d')
    current_time_str = current_time.strftime('%H:%M')
    
    # البحث عن الملاحظ بناءً على الرقم المدني والتاريخ والوقت
    observer = Observer.query.filter(
        Observer.civil_id == session['civil_id'],
        Observer.date == current_date
    ).first()
    
    # إذا وجد ملاحظ، التحقق من الوقت
    if observer:
        school_settings = get_school_settings()
        if school_settings and school_settings.observer_time:
            # تحويل وقت الملاحظة من الإعدادات إلى تنسيق قابل للمقارنة
            observer_time = school_settings.observer_time
            
            # تحويل الوقت العربي إلى تنسيق 24 ساعة
            if 'صباحاً' in observer_time or 'مساءً' in observer_time:
                time_match = re.search(r'(\d+):(\d+)\s+(صباحاً|مساءً)', observer_time)
                if time_match:
                    hours = int(time_match.group(1))
                    minutes = int(time_match.group(2))
                    ampm = time_match.group(3)
                    
                    if ampm == 'مساءً' and hours != 12:
                        hours += 12
                    elif ampm == 'صباحاً' and hours == 12:
                        hours = 0
                    
                    observer_time_24 = f"{hours:02d}:{minutes:02d}"
                else:
                    observer_time_24 = "08:00"  # وقت افتراضي
            else:
                observer_time_24 = observer_time
            
            # التحقق من أن الوقت الحالي أكبر من أو يساوي وقت الملاحظة
            if current_time_str < observer_time_24:
                observer = None  # إخفاء الملاحظ إذا لم يحن الوقت بعد
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('user_observer.html', 
                         observer=observer, 
                         school_settings=school_settings, 
                         current_year=current_year,
                         current_date=current_date,
                         current_time=current_time_str)

@app.route('/user/inquiries', methods=['GET', 'POST'])
def user_inquiries():
    if 'civil_id' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    # التحقق من حالة تفعيل استفسارات المعلمين
    teacher_inquiries_enabled = get_system_setting('teacher_inquiries_enabled', '1')
    if teacher_inquiries_enabled != '1':
        flash('استفسارات المعلمين معطلة مؤقتاً من قبل الإدارة', 'warning')
        return redirect(url_for('user_home'))
    
    user = User.query.filter_by(civil_id=session['civil_id']).first()
    if not user:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            # التحقق من رقم التليفون
            phone = request.form['phone'].strip()
            if not phone.isdigit() or len(phone) != 8:
                flash('يجب أن يكون رقم التليفون مكون من 8 أرقام فقط', 'danger')
                return redirect(url_for('user_inquiries'))
            
            # إنشاء استفسار جديد للمستخدم
            inquiry = Inquiry(
                student_civil_id=user.civil_id,  # استخدام الرقم المدني للمستخدم
                student_name=user.name,          # اسم المستخدم
                student_grade=user.subject,      # المادة في حقل student_grade
                student_section='-',             # لا يوجد شعبة للمستخدمين
                user_type=user.job_title if user.job_title else 'مستخدم',  # المسمى الوظيفي في حقل user_type
                message_type=request.form['message_type'],
                title=request.form['title'],
                message=request.form['message'],
                phone=phone,
                status='قيد المراجعة'
            )
            
            db.session.add(inquiry)
            db.session.commit()
            
            flash('تم إرسال الرسالة، شكرًا لتواصلك معنا', 'success')
            return redirect(url_for('user_inquiries'))
        except Exception as e:
            flash('حدث خطأ أثناء إرسال الرسالة. يرجى المحاولة مرة أخرى.', 'danger')
            return redirect(url_for('user_inquiries'))
    
    try:
        # تحديث حالة القراءة للاستفسارات المردود عليها
        Inquiry.query.filter_by(
            student_civil_id=user.civil_id,
            status='تم الرد',
            is_read=False
        ).update({'is_read': True})
        db.session.commit()
        
        # جلب استفسارات المستخدم
        inquiries = Inquiry.query.filter_by(student_civil_id=user.civil_id).order_by(Inquiry.submission_date.desc()).all()
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_inquiries.html', user=user, inquiries=inquiries, school_settings=school_settings, current_year=current_year)
    except Exception as e:
        flash('حدث خطأ في عرض الاستفسارات. يرجى المحاولة مرة أخرى.', 'danger')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('user_inquiries.html', user=user, inquiries=[], school_settings=school_settings, current_year=current_year)

@app.route('/change_password', methods=['GET', 'POST'])
def change_password():
    """صفحة تغيير كلمة المرور الجديدة مع تصميم محسن"""
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    
    user = User.query.filter_by(civil_id=session['civil_id']).first()
    if not user:
        flash('المستخدم غير موجود', 'danger')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        
        # التحقق من كلمة المرور الحالية
        if not check_password_hash(user.password, current_password):
            return jsonify({'success': False, 'message': 'كلمة المرور الحالية غير صحيحة'})
        
        # التحقق من تطابق كلمة المرور الجديدة
        if new_password != confirm_password:
            return jsonify({'success': False, 'message': 'كلمة المرور الجديدة غير متطابقة مع التأكيد'})
        
        # التحقق من طول كلمة المرور
        if len(new_password) < 6:
            return jsonify({'success': False, 'message': 'كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل'})
        
        # التحقق من أن كلمة المرور الجديدة مختلفة عن الحالية
        if check_password_hash(user.password, new_password):
            return jsonify({'success': False, 'message': 'كلمة المرور الجديدة يجب أن تكون مختلفة عن الحالية'})
        
        try:
            # تحديث كلمة المرور
            user.password = generate_password_hash(new_password)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='تحديث',
                table_name='users',
                record_id=user.civil_id,
                description=f'تم تغيير كلمة المرور للمستخدم: {user.name}'
            )
            
            return jsonify({'success': True, 'message': 'تم تغيير كلمة المرور بنجاح'})
            
        except Exception as e:
            db.session.rollback()
            return jsonify({'success': False, 'message': f'حدث خطأ أثناء تغيير كلمة المرور: {str(e)}'})
    
    # عرض الصفحة
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('change_password.html', school_settings=school_settings, current_year=current_year)

@app.route('/user_change_password', methods=['GET', 'POST'])
def user_change_password():
    # السماح لأي مستخدم مسجل دخول بتغيير كلمة المرور بغض النظر عن الدور
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    user = User.query.filter_by(civil_id=session['civil_id']).first()
    if request.method == 'POST':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        if not user or not check_password_hash(user.password, current_password):
            flash('كلمة المرور الحالية غير صحيحة', 'danger')
        elif new_password != confirm_password:
            flash('كلمة المرور الجديدة غير متطابقة مع التأكيد', 'danger')
        elif len(new_password) < 4:
            flash('كلمة المرور الجديدة يجب أن تكون 4 أحرف أو أكثر', 'danger')
        else:
            user.password = generate_password_hash(new_password)
            db.session.commit()
            # إظهار رسالة نجاح، ثم تسجيل الخروج وإعادة التوجيه إلى صفحة الدخول
            flash('تم تغيير كلمة المرور بنجاح، يرجى تسجيل الدخول مجددًا', 'success')
            for k in ['civil_id', 'name', 'role']:
                session.pop(k, None)
            return redirect(url_for('login'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('user_change_password.html', school_settings=school_settings, current_year=current_year)

@app.route('/student_login', methods=['GET', 'POST'])
def student_login():
    if request.method == 'POST':
        civil_id = request.form.get('civil_id')
        password = request.form.get('password')
        student = Student.query.filter_by(civil_id=civil_id).first()
        if student and student.password == password:
            session['student_civil_id'] = civil_id
            return redirect(url_for('student_home'))
        else:
            flash('الرقم المدني أو كلمة المرور غير صحيحة', 'danger')
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_login.html', school_settings=school_settings, current_year=current_year)

@app.route('/student_home')
def student_home():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    try:
        student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
        # حساب الاستفسارات غير المقروءة للطالب
        unread_inquiries_count = Inquiry.query.filter_by(
            student_civil_id=session['student_civil_id'],
            status='تم الرد',
            is_read=False
        ).count()
        
        # جلب تنبيهات الطالب غير المقروءة
        unread_notifications = StudentNotification.query.filter_by(
            student_civil_id=session['student_civil_id'],
            is_read=False
        ).order_by(StudentNotification.created_at.desc()).limit(5).all()
        
        # الحصول على حالة تفعيل استفسارات الطلاب
        student_inquiries_enabled = get_system_setting('student_inquiries_enabled', '1')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('student_home.html', student=student, unread_inquiries_count=unread_inquiries_count, unread_notifications=unread_notifications, student_inquiries_enabled=student_inquiries_enabled, school_settings=school_settings, current_year=current_year)
    except Exception as e:
        student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
        student_inquiries_enabled = get_system_setting('student_inquiries_enabled', '1')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('student_home.html', student=student, unread_inquiries_count=0, unread_notifications=[], student_inquiries_enabled=student_inquiries_enabled, school_settings=school_settings, current_year=current_year)

@app.route('/student_seat')
def student_seat():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    seat = Seat.query.filter_by(civil_id=session['student_civil_id']).first()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_seat.html', seat=seat, school_settings=school_settings, current_year=current_year)

@app.route('/student_change_password', methods=['GET', 'POST'])
def student_change_password():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if request.method == 'POST':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        if not student or student.password != current_password:
            flash('كلمة المرور الحالية غير صحيحة', 'danger')
        elif new_password != confirm_password:
            flash('كلمة المرور الجديدة غير متطابقة مع التأكيد', 'danger')
        elif len(new_password) < 4:
            flash('كلمة المرور الجديدة يجب أن تكون 4 أحرف أو أكثر', 'danger')
        else:
            student.password = new_password
            db.session.commit()
            flash('تم تغيير كلمة المرور بنجاح', 'success')
            return redirect(url_for('student_home'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_change_password.html', school_settings=school_settings, current_year=current_year)

@app.route('/student_materials')
def student_materials():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_materials.html', student=student, school_settings=school_settings, current_year=current_year)

@app.route('/student/positives')
def student_positives():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    # جلب السلوكيات الإيجابية للطالب
    positives = PositiveBehavior.query.filter_by(student_civil_id=student.civil_id).order_by(PositiveBehavior.created_at.desc()).all()
    total = len(positives)
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_positives.html', student=student, positives=positives, total=total, school_settings=school_settings, current_year=current_year)

@app.route('/student/negatives')
def student_negatives():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    negatives = NegativeBehavior.query.filter_by(student_civil_id=student.civil_id).order_by(NegativeBehavior.created_at.desc()).all()
    total = len(negatives)
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('student_negatives.html', student=student, negatives=negatives, total=total, school_settings=school_settings, current_year=current_year)

@app.route('/admin/student-file', methods=['GET', 'POST'])
@login_required
def admin_student_file():
    """ملف الطالب - متاح لجميع الصلاحيات"""
    school_settings = get_school_settings()
    
    # قوائم مبدئية بدون تكرار
    grades = [g[0] for g in db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()]
    sections = [s[0] for s in db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()]
    student_names = [n[0] for n in db.session.query(Student.name).distinct().order_by(Student.name.asc()).all()]
    
    student_data = None
    if request.method == 'POST':
        student_civil_id = request.form.get('student_civil_id')
        if student_civil_id:
            student = Student.query.get(student_civil_id)
            if student:
                # جلب سجلات الحضور/الغياب للفصل الخاص بالطالب
                attendance_records = Attendance.query.filter(
                    Attendance.grade == student.grade,
                    Attendance.section == student.section
                ).all()

                # نحسب أيام الغياب فقط إذا كان للطالب حالة 'absent' في يوم ما على الأقل
                absence_days = {}
                late_records = []
                for record in attendance_records:
                    if not record.date:
                        continue
                    try:
                        data = json.loads(record.attendance_data or '{}')
                    except Exception:
                        continue
                    status = data.get(student.civil_id)
                    if not status:
                        # إذا لم يكن للطالب إدخال، لا يُحسب غياب
                        continue
                    date_str = record.date.strftime('%Y-%m-%d')
                    if status == 'absent':
                        if date_str not in absence_days:
                            absence_days[date_str] = {
                                'date': record.date,
                                'periods': [],
                                'teachers': []
                            }
                        absence_days[date_str]['periods'].append(record.period)
                        if record.teacher_name and record.teacher_name not in absence_days[date_str]['teachers']:
                            absence_days[date_str]['teachers'].append(record.teacher_name)
                    elif status == 'late':
                        late_records.append({
                            'date': record.date,
                            'period': record.period,
                            'teacher_name': record.teacher_name
                        })

                positive_behaviors = PositiveBehavior.query.filter_by(student_civil_id=student.civil_id).all()
                negative_behaviors = NegativeBehavior.query.filter_by(student_civil_id=student.civil_id).all()
                pledges = Pledge.query.filter_by(student_civil_id=student.civil_id).all()
                classes = Class.query.filter_by(student_civil_id=student.civil_id).all()
                summons = Summons.query.filter_by(student_civil_id=student.civil_id).all()

                student_data = {
                    'student': student,
                    'attendance': list(absence_days.values()),
                    'late_records': late_records,
                    'positives': positive_behaviors,
                    'negatives': negative_behaviors,
                    'pledges': pledges,
                    'classes': classes,
                    'summons': summons,
                    'totals': {
                        'attendance': len(absence_days),  # أيام الغياب فقط
                        'late': len(late_records),
                        'positives': len(positive_behaviors),
                        'negatives': len(negative_behaviors),
                        'pledges': len(pledges),
                        'classes': len(classes),
                        'summons': len(summons)
                    }
                }
    
    return render_template('admin_student_file.html',
                           grades=grades,
                           sections=sections,
                           student_names=student_names,
                           student_data=student_data,
                           school_settings=school_settings,
                           session=session)

@app.route('/student_attendance')
def student_attendance():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    
    # جلب سجلات الحضور للطالب
    attendance_query = Attendance.query.filter(
        Attendance.grade == student.grade,
        Attendance.section == student.section
    ).order_by(Attendance.date.desc())
    
    # جلب جميع السجلات بدون pagination
    attendance_records = attendance_query.all()
    
    # تحليل بيانات الغياب للطالب
    student_absences = []
    absent_dates = set()  # لتتبع الأيام التي فيها غياب
    late_dates = set()    # لتتبع الأيام التي فيها تأخير
    daily_details = {}    # تفاصيل كل يوم
    
    for record in attendance_records:
        try:
            attendance_data = json.loads(record.attendance_data)
            if student.civil_id in attendance_data:
                status = attendance_data[student.civil_id]
                date_key = record.date.isoformat()
                
                if status == 'absent':
                    student_absences.append({
                        'date': record.date,
                        'period': record.period,
                        'teacher_name': record.teacher_name,
                        'created_at': record.created_at,
                        'status': 'غياب بدون عذر',
                        'status_color': 'red'
                    })
                    absent_dates.add(record.date)
                    
                    # إضافة تفاصيل اليوم
                    if date_key not in daily_details:
                        daily_details[date_key] = {
                            'date': record.date,
                            'absences': [],
                            'late': [],
                            'total_absences': 0,
                            'total_late': 0
                        }
                    daily_details[date_key]['absences'].append({
                        'period': record.period,
                        'teacher_name': record.teacher_name,
                        'created_at': record.created_at
                    })
                    daily_details[date_key]['total_absences'] += 1
                    
                elif status == 'late':
                    student_absences.append({
                        'date': record.date,
                        'period': record.period,
                        'teacher_name': record.teacher_name,
                        'created_at': record.created_at,
                        'status': 'تأخير',
                        'status_color': 'orange'
                    })
                    late_dates.add(record.date)
                    
                    # إضافة تفاصيل اليوم
                    if date_key not in daily_details:
                        daily_details[date_key] = {
                            'date': record.date,
                            'absences': [],
                            'late': [],
                            'total_absences': 0,
                            'total_late': 0
                        }
                    daily_details[date_key]['late'].append({
                        'period': record.period,
                        'teacher_name': record.teacher_name,
                        'created_at': record.created_at
                    })
                    daily_details[date_key]['total_late'] += 1
        except (json.JSONDecodeError, KeyError):
            continue
    
    # إحصائيات حسب التاريخ (كل يوم يحسب مرة واحدة)
    stats = {
        'total_absences': len(absent_dates),  # عدد الأيام التي فيها غياب
        'total_late': len(late_dates),        # عدد الأيام التي فيها تأخير
        'total_records': len(student_absences)  # إجمالي السجلات (كل حصة)
    }
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    
    # تحويل daily_details إلى قائمة مرتبة حسب التاريخ
    daily_absences = []
    for date_key in sorted(daily_details.keys(), reverse=True):
        day_data = daily_details[date_key]
        daily_absences.append({
            'date': day_data['date'],
            'total_absences': day_data['total_absences'],
            'total_late': day_data['total_late'],
            'absences': day_data['absences'],
            'late': day_data['late'],
            'has_absences': day_data['total_absences'] > 0,
            'has_late': day_data['total_late'] > 0
        })
    
    return render_template('student_attendance.html', 
                         student=student, 
                         absences=student_absences,
                         daily_absences=daily_absences,
                         stats=stats,
                         school_settings=school_settings, 
                         current_year=current_year)

@app.route('/student_class')
def student_class():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    
    # جلب جميع حالات الفصل للطالب
    class_records = Class.query.filter_by(student_civil_id=student.civil_id).order_by(Class.created_at.desc()).all()
    
    # إحصائيات مبسطة (غير مستخدمة في العرض الحالي ولكن تُمرر للمرونة)
    total_classes = len(class_records)
    active_classes = len([c for c in class_records if c.status == 'active'])
    
    stats = {
        'total_classes': total_classes,
        'active_classes': active_classes
    }
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    today_date = get_kuwait_time().date()
    
    return render_template('student_class.html', 
                         student=student, 
                         class_records=class_records,
                         stats=stats,
                         school_settings=school_settings, 
                         today_date=today_date,
                         current_year=current_year)

@app.route('/student_pledges')
def student_pledges():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))

    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))

    # جلب جميع التعهدات للطالب
    pledges = Pledge.query.filter_by(student_civil_id=student.civil_id).order_by(Pledge.created_at.desc()).all()

    # ملخص إحصائي
    total_pledges = len(pledges)

    school_settings = get_school_settings()
    current_year = get_kuwait_time().year

    return render_template(
        'student_pledges.html',
        student=student,
        pledges=pledges,
        total_pledges=total_pledges,
        school_settings=school_settings,
        current_year=current_year
    )

@app.route('/student_summons')
def student_summons():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))

    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))

    # جلب جميع الاستدعاءات للطالب
    summons_list = Summons.query.filter_by(student_civil_id=student.civil_id).order_by(Summons.created_at.desc()).all()

    # ملخص إحصائي
    total_summons = len(summons_list)

    school_settings = get_school_settings()
    current_year = get_kuwait_time().year

    return render_template(
        'student_summons.html',
        student=student,
        summons_list=summons_list,
        total_summons=total_summons,
        school_settings=school_settings,
        current_year=current_year
    )

@app.route('/student_inquiries', methods=['GET', 'POST'])
def student_inquiries():
    if 'student_civil_id' not in session:
        return redirect(url_for('student_login'))
    
    # التحقق من حالة تفعيل استفسارات الطلاب
    student_inquiries_enabled = get_system_setting('student_inquiries_enabled', '1')
    if student_inquiries_enabled != '1':
        flash('استفسارات الطلاب معطلة مؤقتاً من قبل الإدارة', 'warning')
        return redirect(url_for('student_home'))
    
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return redirect(url_for('student_login'))
    
    if request.method == 'POST':
        try:
            # التحقق من رقم التليفون
            phone = request.form['phone'].strip()
            if not phone.isdigit() or len(phone) != 8:
                flash('يجب أن يكون رقم التليفون مكون من 8 أرقام فقط', 'danger')
                return redirect(url_for('student_inquiries'))
            
            # إنشاء استفسار جديد
            inquiry = Inquiry(
                student_civil_id=student.civil_id,
                student_name=student.name,
                student_grade=student.grade,
                student_section=student.section,
                user_type='طالب',
                message_type=request.form['message_type'],
                title=request.form['title'],
                message=request.form['message'],
                phone=phone,
                status='قيد المراجعة'
            )
            
            db.session.add(inquiry)
            db.session.commit()
            
            flash('تم إرسال الرسالة، شكرًا لتواصلك معنا', 'success')
            return redirect(url_for('student_inquiries'))
        except Exception as e:
            flash('حدث خطأ أثناء إرسال الرسالة. يرجى المحاولة مرة أخرى.', 'danger')
            return redirect(url_for('student_inquiries'))
    
    try:
        # تحديث حالة القراءة للاستفسارات المردود عليها
        Inquiry.query.filter_by(
            student_civil_id=student.civil_id,
            status='تم الرد',
            is_read=False
        ).update({'is_read': True})
        db.session.commit()
        
        # جلب استفسارات الطالب
        inquiries = Inquiry.query.filter_by(student_civil_id=student.civil_id).order_by(Inquiry.submission_date.desc()).all()
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('student_inquiries.html', student=student, inquiries=inquiries, school_settings=school_settings, current_year=current_year)
    except Exception as e:
        flash('حدث خطأ في عرض الاستفسارات. يرجى المحاولة مرة أخرى.', 'danger')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('student_inquiries.html', student=student, inquiries=[], school_settings=school_settings, current_year=current_year)

@app.route('/api/student_materials')
def api_student_materials():
    if 'student_civil_id' not in session:
        return {'error': 'غير مصرح'}, 401
    
    student = Student.query.filter_by(civil_id=session['student_civil_id']).first()
    if not student:
        return {'error': 'غير مصرح'}, 401
    
    # جلب المواد التعليمية للمرحلة المحددة للطالب فقط
    materials = EducationalMaterial.query.filter_by(stage=student.grade).order_by(EducationalMaterial.upload_date.desc()).all()
    
    # تحويل البيانات إلى JSON
    materials_data = []
    for material in materials:
        materials_data.append({
            'id': material.id,
            'stage': material.stage,
            'subject': material.subject,
            'title': material.title,
            'description': material.description,
            'material_type': material.material_type,
            'file_path': material.file_path,
            'video_url': material.video_url,
            'upload_date': material.upload_date.isoformat() if material.upload_date else None
        })
    
    return jsonify(materials_data)

@app.route('/user_materials')
def user_materials():
    if 'civil_id' not in session:
        return redirect(url_for('login'))
    
    # التحقق من أن المستخدم موجود
    user = User.query.filter_by(civil_id=session['civil_id']).first()
    if not user:
        flash('المستخدم غير موجود', 'error')
        return redirect(url_for('user_home'))
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('teacher_materials.html', school_settings=school_settings, current_year=current_year)

@app.route('/api/user_materials')
def api_user_materials():
    if 'civil_id' not in session:
        return {'error': 'غير مصرح'}, 401
    
    # التحقق من أن المستخدم موجود
    user = User.query.filter_by(civil_id=session['civil_id']).first()
    if not user:
        return {'error': 'غير مصرح'}, 401
    
    # جلب جميع المواد التعليمية للمعلم
    materials = EducationalMaterial.query.order_by(EducationalMaterial.upload_date.desc()).all()
    
    # تحويل البيانات إلى JSON
    materials_data = []
    for material in materials:
        materials_data.append({
            'id': material.id,
            'stage': material.stage,
            'subject': material.subject,
            'title': material.title,
            'description': material.description,
            'material_type': material.material_type,
            'file_path': material.file_path,
            'video_url': material.video_url,
            'upload_date': material.upload_date.isoformat() if material.upload_date else None
        })
    
    return jsonify(materials_data)

@app.route('/teacher_materials')
def teacher_materials():
    return redirect(url_for('user_materials'))

@app.route('/api/teacher_materials')
def api_teacher_materials():
    return redirect(url_for('api_user_materials'))

@app.route('/admin/students', methods=['GET', 'POST'])
def admin_students():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        civil_id = request.form.get('civil_id')
        name = request.form.get('name')
        grade = request.form.get('grade')
        section = request.form.get('section')
        password = request.form.get('password')
        # قبول أي طول للرقم المدني بشرط أن يكون أرقام فقط
        if not civil_id or not civil_id.isdigit():
            flash('الرقم المدني يجب أن يكون رقمًا فقط', 'danger')
        elif Student.query.filter_by(civil_id=civil_id).first():
            flash('يوجد طالب مسجل بهذا الرقم المدني بالفعل', 'danger')
        else:
            student = Student(civil_id=civil_id, name=name, grade=grade, section=section, password=password)
            db.session.add(student)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='students',
                record_id=civil_id,
                new_data={
                    'civil_id': civil_id,
                    'name': name,
                    'grade': grade,
                    'section': section
                },
                description=f'تم إضافة طالب جديد: {name}'
            )
            
            flash('تمت إضافة الطالب بنجاح', 'success')
        return redirect(url_for('admin_students'))
    students = Student.query.order_by(Student.name.asc()).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_students.html', students=students, school_settings=school_settings, current_year=current_year)

@app.route('/admin/students/edit/<civil_id>', methods=['GET', 'POST'])
def edit_student(civil_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    student = Student.query.get_or_404(civil_id)
    if request.method == 'POST':
        # حفظ البيانات القديمة قبل التعديل
        old_data = {
            'civil_id': student.civil_id,
            'name': student.name,
            'grade': student.grade,
            'section': student.section
        }
        
        student.name = request.form.get('name')
        student.grade = request.form.get('grade')
        student.section = request.form.get('section')
        student.password = request.form.get('password')
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='تعديل',
            table_name='students',
            record_id=civil_id,
            old_data=old_data,
            new_data={
                'civil_id': student.civil_id,
                'name': student.name,
                'grade': student.grade,
                'section': student.section
            },
            description=f'تم تعديل بيانات الطالب: {student.name}'
        )
        
        flash('تم تعديل بيانات الطالب بنجاح', 'success')
        return redirect(url_for('admin_students'))
    students = Student.query.order_by(Student.name.asc()).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_students.html', students=students, edit_student=student, school_settings=school_settings, current_year=current_year)

@app.route('/admin/students/delete/<civil_id>', methods=['POST'])
def delete_student(civil_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    student = Student.query.get_or_404(civil_id)

    # حفظ بيانات الطالب قبل الحذف
    student_data = {
        'civil_id': student.civil_id,
        'name': student.name,
        'grade': student.grade,
        'section': student.section
    }

    try:
        # حذف السجلات التابعة قبل حذف الطالب لتجنب أخطاء القيود المرجعية في الإنتاج
        # استفسارات
        Inquiry.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # ترشيحات واستبيانات النجوم
        StudentCouncilCandidate.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        StarNomination.query.filter(
            (StarNomination.student_id == civil_id) | (StarNomination.student_civil_id == civil_id)
        ).delete(synchronize_session=False)
        # التعهدات
        Pledge.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # الفصول
        Class.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # الاستدعاءات
        Summons.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # الخروج من المدرسة
        StudentCheckout.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # السلوكيات
        NegativeBehavior.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        PositiveBehavior.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # الإشعارات
        StudentNotification.query.filter_by(student_civil_id=civil_id).delete(synchronize_session=False)
        # الحالات الخاصة (لا يوجد FK لكن مرتبطة بالرقم المدني نصياً)
        SpecialCase.query.filter_by(student_id=civil_id).delete(synchronize_session=False)

        # أخيراً حذف الطالب
        db.session.delete(student)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash('حدث خطأ أثناء الحذف: ' + str(e), 'error')
        return redirect(url_for('admin_students'))

    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='students',
        record_id=civil_id,
        old_data=student_data,
        description=f'تم حذف الطالب: {student_data["name"]}'
    )

    flash('تم حذف الطالب بنجاح', 'success')
    return redirect(url_for('admin_students'))

@app.route('/admin/students/delete_all', methods=['POST'])
def delete_all_students():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    try:
        # حذف جميع السجلات التابعة أولاً
        Inquiry.query.delete()
        StudentCouncilCandidate.query.delete()
        StarNomination.query.delete()
        Pledge.query.delete()
        Class.query.delete()
        Summons.query.delete()
        StudentCheckout.query.delete()
        NegativeBehavior.query.delete()
        PositiveBehavior.query.delete()
        StudentNotification.query.delete()
        SpecialCase.query.delete()

        # ثم حذف الطلاب
        deleted = Student.query.delete()
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash('حدث خطأ أثناء حذف جميع بيانات الطلاب: ' + str(e), 'error')
        return redirect(url_for('admin_students'))

    # تسجيل العملية في سجل العمليات
    log_activity(
        operation_type='حذف',
        table_name='students',
        description=f'تم حذف جميع بيانات الطلاب ({deleted} سجل)'
    )

    flash(f'تم حذف جميع بيانات الطلاب ({deleted} سجل)', 'success')
    return redirect(url_for('admin_students'))

@app.route('/admin/students/upload', methods=['POST'])
def upload_students():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    file = request.files.get('excel_file')
    if not file:
        flash('يرجى اختيار ملف إكسل', 'danger')
        return redirect(url_for('admin_students'))
    try:
        # قراءة الأعمدة كسلاسل نصية
        df = pd.read_excel(
            file,
            engine='openpyxl',
            dtype={
                'الرقم المدني': str,
                'اسم الطالب': str,
                'الصف': str,
                'الشعبة': str,
                'كلمة المرور': str
            }
        )
        required_cols = ['الرقم المدني', 'اسم الطالب', 'الصف', 'الشعبة', 'كلمة المرور']
        if not all(col in df.columns for col in required_cols):
            flash('ملف الإكسل يجب أن يحتوي على الأعمدة: ' + ', '.join(required_cols), 'danger')
            return redirect(url_for('admin_students'))
        added = 0
        invalid_students = []
        for _, row in df.iterrows():
            civil_id_raw = (str(row['الرقم المدني']) if pd.notna(row['الرقم المدني']) else '').strip()
            name = (str(row['اسم الطالب']) if pd.notna(row['اسم الطالب']) else '').strip() or '-'
            grade = (str(row['الصف']) if pd.notna(row['الصف']) else '').strip() or '-'
            section = (str(row['الشعبة']) if pd.notna(row['الشعبة']) else '').strip() or '-'

            # تنظيف الرقم المدني من أي محارف غير رقمية
            import re as _re
            civil_digits = ''.join(_re.findall(r'\d', civil_id_raw))
            civil_id = civil_digits

            # حساب كلمة المرور كآخر 4 أرقام من الرقم المدني وفق السياسة المطلوبة
            password = civil_id[-4:] if len(civil_id) >= 4 else '-'

            # قبول أي طول للرقم المدني بشرط أن يكون أرقام فقط وعدم التكرار
            if civil_id and civil_id.isdigit() and not Student.query.filter_by(civil_id=civil_id).first():
                student = Student(civil_id=civil_id, name=name, grade=grade, section=section, password=password)
                db.session.add(student)
                added += 1
            else:
                if not civil_id or not civil_id.isdigit():
                    invalid_students.append({'name': name, 'civil_id': civil_id, 'grade': grade, 'section': section})
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='إضافة',
            table_name='students',
            description=f'تم رفع ملف إكسل وإضافة {added} طالب جديد'
        )
        
        flash(f'تمت إضافة {added} طالب جديد', 'success')
        if invalid_students:
            report = '''
            <div dir="rtl" class="my-4">
                <div class="font-bold text-red-700 mb-2">الطلاب الذين لم يتم إضافتهم بسبب الرقم المدني غير صحيح (يجب أن يكون 12 رقم):</div>
                <div class="overflow-x-auto">
                    <table class="min-w-[320px] max-w-full bg-white border border-red-300 rounded text-xs md:text-base my-2 text-right">
                        <thead class="bg-red-100">
                            <tr>
                                <th class="px-4 py-2 border-b">اسم الطالب</th>
                                <th class="px-4 py-2 border-b">الرقم المدني</th>
                                <th class="px-4 py-2 border-b">الصف</th>
                                <th class="px-4 py-2 border-b">الشعبة</th>
                            </tr>
                        </thead>
                        <tbody>
            '''
            for s in invalid_students:
                report += f'<tr><td class="px-4 py-2 border-b">{s["name"]}</td><td class="px-4 py-2 border-b">{s["civil_id"]}</td><td class="px-4 py-2 border-b">{s.get("grade", "-")}</td><td class="px-4 py-2 border-b">{s.get("section", "-")}</td></tr>'
            report += '''
                        </tbody>
                    </table>
                </div>
            </div>
            '''
            flash(report, 'danger')
    except Exception as e:
        flash('حدث خطأ أثناء معالجة الملف: ' + str(e), 'danger')
    return redirect(url_for('admin_students'))

@app.route('/admin/students/template')
def students_template():
    import io
    output = io.BytesIO()
    import pandas as pd
    from openpyxl import Workbook
    from openpyxl.utils.dataframe import dataframe_to_rows
    from openpyxl.worksheet.datavalidation import DataValidation
    
    # إنشاء DataFrame فارغ
    df = pd.DataFrame(columns=['الرقم المدني', 'اسم الطالب', 'الصف', 'الشعبة', 'كلمة المرور'])
    
    # إنشاء ملف Excel باستخدام openpyxl
    wb = Workbook()
    ws = wb.active
    
    # إضافة العناوين
    for r in dataframe_to_rows(df, index=False, header=True):
        ws.append(r)
    
    # تعيين تنسيق نصي للأعمدة الحساسة (الرقم المدني وكلمة المرور)
    from openpyxl.styles import numbers
    for row in ws['A2':'A1000']:
        for cell in row:
            cell.number_format = numbers.FORMAT_TEXT
    for row in ws['E2':'E1000']:
        for cell in row:
            cell.number_format = numbers.FORMAT_TEXT

    # إضافة المعادلة في أول خلية من عمود كلمة المرور (العمود E)
    # استخدام آخر 4 أرقام من الرقم المدني في العمود A
    ws['E2'] = '=RIGHT(A2,4)'
    
    # إضافة قائمة منسدلة للصف (العمود C)
    grade_validation = DataValidation(
        type="list",
        formula1='"10,11 أدبي,11 علمي,12 أدبي,12 علمي"',
        allow_blank=True
    )
    grade_validation.add('C2:C1000')  # تطبيق على العمود C من الصف 2 إلى 1000
    ws.add_data_validation(grade_validation)
    
    # إضافة قائمة منسدلة للشعبة (العمود D)
    section_validation = DataValidation(
        type="list",
        formula1='"1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"',
        allow_blank=True
    )
    section_validation.add('D2:D1000')  # تطبيق على العمود D من الصف 2 إلى 1000
    ws.add_data_validation(section_validation)
    
    # حفظ الملف
    wb.save(output)
    output.seek(0)
    
    return send_file(output, as_attachment=True, download_name='students_template.xlsx', mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/admin/subjects', methods=['GET', 'POST'])
def admin_subjects():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        stage = request.form.get('stage')
        subject_name = request.form.get('subject')
        if not stage or not subject_name:
            flash('يجب اختيار المرحلة وكتابة اسم المادة', 'danger')
        elif Subject.query.filter_by(stage=stage, subject=subject_name).first():
            flash('هذه المادة مسجلة بالفعل لهذه المرحلة', 'danger')
        else:
            s = Subject(stage=stage, subject=subject_name)
            db.session.add(s)
            db.session.commit()
            
            # تسجيل العملية
            log_activity(
                operation_type='إضافة',
                table_name='subjects',
                record_id=str(s.id),
                new_data={
                    'id': s.id,
                    'stage': s.stage,
                    'subject': s.subject
                },
                description=f'إضافة مادة جديدة: {s.subject} للمرحلة {s.stage}'
            )
            
            flash('تمت إضافة المادة بنجاح', 'success')
        return redirect(url_for('admin_subjects'))
    subjects = Subject.query.order_by(Subject.stage, Subject.subject).all()
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_subjects.html', subjects=subjects, school_settings=school_settings, current_year=current_year)

@app.route('/admin/subjects/edit/<int:subject_id>', methods=['GET', 'POST'])
def edit_subject(subject_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    subject = Subject.query.get_or_404(subject_id)
    if request.method == 'POST':
        stage = request.form.get('stage')
        subject_name = request.form.get('subject')
        if not stage or not subject_name:
            flash('يجب اختيار المرحلة وكتابة اسم المادة', 'danger')
        elif Subject.query.filter(Subject.stage==stage, Subject.subject==subject_name, Subject.id!=subject_id).first():
            flash('هذه المادة مسجلة بالفعل لهذه المرحلة', 'danger')
        else:
            # تسجيل البيانات القديمة قبل التعديل
            old_data = {
                'id': subject.id,
                'stage': subject.stage,
                'subject': subject.subject
            }
            
            subject.stage = stage
            subject.subject = subject_name
            db.session.commit()
            
            # تسجيل العملية
            log_activity(
                operation_type='تعديل',
                table_name='subjects',
                record_id=str(subject_id),
                old_data=old_data,
                new_data={
                    'id': subject.id,
                    'stage': subject.stage,
                    'subject': subject.subject
                },
                description=f'تعديل مادة: {old_data["subject"]} إلى {subject.subject}'
            )
            
            flash('تم تعديل المادة بنجاح', 'success')
            return redirect(url_for('admin_subjects'))
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('edit_subject.html', subject=subject, school_settings=school_settings, current_year=current_year)

@app.route('/admin/subjects/delete/<int:subject_id>', methods=['POST'])
def delete_subject(subject_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    subject = Subject.query.get_or_404(subject_id)
    
    # تسجيل البيانات القديمة قبل الحذف
    old_data = {
        'id': subject.id,
        'stage': subject.stage,
        'subject': subject.subject
    }
    
    db.session.delete(subject)
    db.session.commit()
    
    # تسجيل العملية
    log_activity(
        operation_type='حذف',
        table_name='subjects',
        record_id=str(subject_id),
        old_data=old_data,
        description=f'حذف مادة: {old_data["subject"]}'
    )
    
    flash('تم حذف المادة بنجاح', 'success')
    return redirect(url_for('admin_subjects'))

@app.route('/admin/upload_materials', methods=['GET', 'POST'])
def admin_upload_materials():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        stage = request.form.get('stage')
        semester = request.form.get('semester')
        subject = request.form.get('subject')
        title = request.form.get('title')
        description = request.form.get('description')
        material_type = request.form.get('material_type')
        
        if not all([stage, semester, subject, title, material_type]):
            flash('يجب ملء جميع الحقول المطلوبة', 'danger')
            return redirect(url_for('admin_upload_materials'))
        
        # التحقق من نوع المادة
        if material_type == 'PDF':
            if 'file' not in request.files or request.files['file'].filename == '':
                flash('يجب رفع ملف PDF', 'danger')
                return redirect(url_for('admin_upload_materials'))
            
            file = request.files['file']
            if file and file.filename.endswith('.pdf'):
                # حفظ الملف
                filename = f"material_{get_kuwait_time().strftime('%Y%m%d_%H%M%S')}_{file.filename}"
                file_path = os.path.join('assets', 'materials', filename)
                os.makedirs(os.path.dirname(file_path), exist_ok=True)
                file.save(file_path)
                
                material = EducationalMaterial(
                    stage=stage,
                    semester=semester,
                    subject=subject,
                    title=title,
                    description=description,
                    material_type='PDF',
                    file_path=filename  # حفظ اسم الملف فقط
                )
                db.session.add(material)
                db.session.commit()
                
                # تسجيل العملية في سجل العمليات
                log_activity(
                    operation_type='إضافة',
                    table_name='educational_materials',
                    record_id=str(material.id),
                    new_data={
                        'id': material.id,
                        'stage': stage,
                        'semester': semester,
                        'subject': subject,
                        'title': title,
                        'description': description,
                        'material_type': 'PDF',
                        'file_path': filename
                    },
                    description=f'تم رفع مادة تعليمية جديدة: {title}'
                )
                
                flash('تم رفع المادة التعليمية بنجاح', 'success')
            else:
                flash('يجب رفع ملف PDF صحيح', 'danger')
        
        elif material_type == 'فيديو':
            video_url = request.form.get('video_url')
            if not video_url:
                flash('يجب إدخال رابط الفيديو', 'danger')
                return redirect(url_for('admin_upload_materials'))
            
            material = EducationalMaterial(
                stage=stage,
                semester=semester,
                subject=subject,
                title=title,
                description=description,
                material_type='فيديو',
                video_url=video_url
            )
            db.session.add(material)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='educational_materials',
                description=f'تم رفع مادة تعليمية جديدة: {title}'
            )
            
            flash('تم رفع المادة التعليمية بنجاح', 'success')
        
        return redirect(url_for('admin_upload_materials'))
    
    # تجميع البيانات للمواد حسب المرحلة
    subjects_data = {}
    subjects = Subject.query.all()
    for subject in subjects:
        if subject.stage not in subjects_data:
            subjects_data[subject.stage] = []
        subjects_data[subject.stage].append(subject.subject)
    
    # جلب المواد المرفوعة
    materials = EducationalMaterial.query.order_by(EducationalMaterial.upload_date.desc()).all()
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('admin_upload_materials.html', subjects_data=subjects_data, materials=materials, school_settings=school_settings, current_year=current_year)

@app.route('/admin/upload_materials/delete/<int:material_id>', methods=['POST'])
def delete_material(material_id):
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    material = EducationalMaterial.query.get_or_404(material_id)
    
    # تسجيل البيانات القديمة قبل الحذف
    old_data = {
        'id': material.id,
        'stage': material.stage,
        'subject': material.subject,
        'title': material.title,
        'description': material.description,
        'material_type': material.material_type,
        'file_path': material.file_path,
        'video_url': material.video_url,
        'upload_date': material.upload_date.isoformat() if material.upload_date else None
    }
    
    # حذف الملف إذا كان موجود
    if material.material_type == 'PDF' and material.file_path:
        try:
            # تنظيف المسار - إزالة التكرار
            if material.file_path.startswith('assets/materials/'):
                file_path = material.file_path
            else:
                file_path = os.path.join('assets', 'materials', material.file_path)
            
            if os.path.exists(file_path):
                os.remove(file_path)
        except:
            pass  # تجاهل الأخطاء في حذف الملف
    
    db.session.delete(material)
    db.session.commit()
    
    # تسجيل العملية
    log_activity(
        operation_type='حذف',
        table_name='educational_materials',
        record_id=material_id,
        old_data=old_data,
        description=f'حذف مادة تعليمية: {old_data["title"]}'
    )
    
    flash('تم حذف المادة التعليمية بنجاح', 'success')
    return redirect(url_for('admin_upload_materials'))

@app.route('/admin/upload_materials/delete_all', methods=['POST'])
def delete_all_materials():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    try:
        # الحصول على عدد المواد قبل الحذف
        materials_count = EducationalMaterial.query.count()
        
        if materials_count == 0:
            flash('لا توجد مواد تعليمية لحذفها', 'info')
            return redirect(url_for('admin_upload_materials'))
        
        # إحصائيات المواد
        pdf_materials = EducationalMaterial.query.filter_by(material_type='PDF').all()
        video_materials = EducationalMaterial.query.filter_by(material_type='فيديو').all()
        
        # حذف جميع ملفات PDF المرفوعة أولاً
        deleted_files = 0
        for material in pdf_materials:
            if material.file_path:
                try:
                    # تنظيف المسار - إزالة التكرار
                    if material.file_path.startswith('assets/materials/'):
                        file_path = material.file_path
                    else:
                        file_path = os.path.join('assets', 'materials', material.file_path)
                    
                    if os.path.exists(file_path):
                        os.remove(file_path)
                        deleted_files += 1
                        print(f"تم حذف الملف: {file_path}")
                except Exception as file_error:
                    print(f"خطأ في حذف الملف {material.file_path}: {file_error}")
                    pass  # تجاهل الأخطاء في حذف الملف
        
        # حذف جميع المواد من قاعدة البيانات
        EducationalMaterial.query.delete()
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='educational_materials',
            old_data={
                'count': materials_count,
                'pdf_count': len(pdf_materials),
                'video_count': len(video_materials),
                'deleted_files': deleted_files
            },
            description=f'حذف جميع المواد التعليمية ({materials_count} مادة) - تم حذف {deleted_files} ملف'
        )
        
        flash(f'تم حذف جميع المواد التعليمية بنجاح!\n• إجمالي المواد: {materials_count}\n• ملفات PDF: {len(pdf_materials)}\n• روابط فيديو: {len(video_materials)}\n• الملفات المحذوفة: {deleted_files}', 'success')
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في حذف جميع المواد: {e}")
        flash(f'حدث خطأ أثناء حذف المواد التعليمية: {str(e)}', 'danger')
    
    return redirect(url_for('admin_upload_materials'))

@app.route('/admin/upload_materials/cleanup_files')
def cleanup_material_files():
    """تنظيف الملفات المفقودة في مجلد assets/materials"""
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    try:
        # الحصول على جميع أسماء الملفات المسجلة في قاعدة البيانات
        registered_files = set()
        materials = EducationalMaterial.query.filter_by(material_type='PDF').all()
        for material in materials:
            if material.file_path:
                # تنظيف اسم الملف
                if material.file_path.startswith('assets/materials/'):
                    filename = material.file_path.split('/')[-1]
                else:
                    filename = material.file_path
                registered_files.add(filename)
        
        # التحقق من الملفات الموجودة فعلياً في المجلد
        materials_dir = os.path.join('assets', 'materials')
        if not os.path.exists(materials_dir):
            flash('مجلد المواد التعليمية غير موجود', 'warning')
            return redirect(url_for('admin_upload_materials'))
        
        actual_files = set()
        orphaned_files = []
        
        for filename in os.listdir(materials_dir):
            if filename.endswith('.pdf'):
                actual_files.add(filename)
                if filename not in registered_files:
                    orphaned_files.append(filename)
        
        if not orphaned_files:
            flash('لا توجد ملفات مفقودة للتنظيف', 'info')
            return redirect(url_for('admin_upload_materials'))
        
        # حذف الملفات المفقودة
        deleted_count = 0
        for filename in orphaned_files:
            try:
                file_path = os.path.join(materials_dir, filename)
                os.remove(file_path)
                deleted_count += 1
                print(f"تم حذف الملف المفقود: {filename}")
            except Exception as e:
                print(f"خطأ في حذف الملف {filename}: {e}")
        
        # تسجيل العملية
        log_activity(
            operation_type='تنظيف',
            table_name='educational_materials',
            old_data={
                'total_files': len(actual_files),
                'registered_files': len(registered_files),
                'orphaned_files': len(orphaned_files),
                'deleted_files': deleted_count
            },
            description=f'تنظيف {deleted_count} ملف مفقود من مجلد المواد التعليمية'
        )
        
        flash(f'تم تنظيف الملفات المفقودة بنجاح!\n• إجمالي الملفات: {len(actual_files)}\n• الملفات المسجلة: {len(registered_files)}\n• الملفات المفقودة: {len(orphaned_files)}\n• الملفات المحذوفة: {deleted_count}', 'success')
        
    except Exception as e:
        print(f"خطأ في تنظيف الملفات: {e}")
        flash(f'حدث خطأ أثناء تنظيف الملفات: {str(e)}', 'danger')
    
    return redirect(url_for('admin_upload_materials'))

@app.route('/admin/fix_material_paths')
def fix_material_paths():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    materials = EducationalMaterial.query.filter_by(material_type='PDF').all()
    fixed_count = 0
    
    for material in materials:
        if material.file_path and 'assets/materials/' in material.file_path:
            # استخراج اسم الملف فقط
            filename = material.file_path.split('/')[-1]
            material.file_path = filename
            fixed_count += 1
    
    if fixed_count > 0:
        db.session.commit()
        flash(f'تم تصحيح {fixed_count} مسار ملف', 'success')
    else:
        flash('لا توجد مسارات تحتاج تصحيح', 'info')
    
    return redirect(url_for('admin_upload_materials'))

@app.route('/admin/fix_database')
def fix_database():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        from sqlalchemy import text
        
        # التحقق من وجود جدول inquiry
        result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='inquiry'"))
        if not result.fetchone():
            # إنشاء الجدول إذا لم يكن موجود
            db.create_all()
            flash('تم إنشاء جميع الجداول المطلوبة بنجاح', 'success')
            return redirect(url_for('admin_dashboard'))
        
        # التحقق من وجود عمود student_section في جدول inquiry
        result = db.session.execute(text("PRAGMA table_info(inquiry)"))
        columns = [row[1] for row in result.fetchall()]
        
        fixed_columns = []
        
        if 'student_section' not in columns:
            # إضافة العمود المفقود
            db.session.execute(text("ALTER TABLE inquiry ADD COLUMN student_section VARCHAR(10)"))
            fixed_columns.append('student_section')
        
        # التحقق من وجود أعمدة أخرى قد تكون مفقودة
        required_columns = {
            'student_civil_id': 'VARCHAR(20)',
            'student_name': 'VARCHAR(100)',
            'student_grade': 'VARCHAR(20)',
            'user_type': 'VARCHAR(20)',
            'message_type': 'VARCHAR(20)',
            'title': 'VARCHAR(200)',
            'message': 'TEXT',
            'phone': 'VARCHAR(20)',
            'status': 'VARCHAR(20)',
            'response': 'TEXT',
            'is_read': 'BOOLEAN',
            'submission_date': 'DATETIME',
            'last_updated': 'DATETIME'
        }
        
        # إنشاء جدول الأنشطة المدرسية إذا لم يكن موجود
        result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='school_activity'"))
        if not result.fetchone():
            db.create_all()
            flash('تم إنشاء جدول الأنشطة المدرسية بنجاح', 'success')
        
        for col_name, col_type in required_columns.items():
            if col_name not in columns:
                db.session.execute(text(f"ALTER TABLE inquiry ADD COLUMN {col_name} {col_type}"))
                fixed_columns.append(col_name)
        
        # التحقق من جدول أحداث التقويم calendar_event وإضافة الأعمدة المفقودة
        try:
            result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='calendar_event'"))
            if not result.fetchone():
                # إنشاء الجدول إذا لم يكن موجود
                db.create_all()
                fixed_columns.append('create_calendar_event_table')
            else:
                # التحقق من أعمدة الجدول
                result = db.session.execute(text("PRAGMA table_info(calendar_event)"))
                calendar_columns = [row[1] for row in result.fetchall()]

                calendar_required_columns = {
                    'title': 'VARCHAR(200)',
                    'event_type': 'VARCHAR(20)',
                    'start_date': 'DATE',
                    'end_date': 'DATE',
                    'event_time': 'VARCHAR(10)',
                    'location': 'VARCHAR(200)',
                    'description': 'TEXT',
                    'grade': 'VARCHAR(20)',
                    'section': 'VARCHAR(10)',
                    'created_at': 'DATETIME',
                    'updated_at': 'DATETIME'
                }

                for col_name, col_type in calendar_required_columns.items():
                    if col_name not in calendar_columns:
                        db.session.execute(text(f"ALTER TABLE calendar_event ADD COLUMN {col_name} {col_type}"))
                        fixed_columns.append(f'calendar_event_{col_name}')
        except Exception as e:
            print(f"خطأ في إصلاح جدول calendar_event: {e}")
        
        # التحقق من وجود الأعمدة الجديدة في جدول school_settings وإضافتها إذا لم تكن موجودة
        try:
            # التحقق من وجود جدول school_settings
            result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='school_settings'"))
            if result.fetchone():
                # التحقق من أعمدة الجدول
                result = db.session.execute(text("PRAGMA table_info(school_settings)"))
                school_settings_columns = [row[1] for row in result.fetchall()]
                
                if 'academic_year' not in school_settings_columns:
                    db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_year VARCHAR(50)"))
                    fixed_columns.append('school_settings_academic_year')
                    print("تم إضافة عمود academic_year")
                
                if 'academic_semester' not in school_settings_columns:
                    db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_semester VARCHAR(50)"))
                    fixed_columns.append('school_settings_academic_semester')
                    print("تم إضافة عمود academic_semester")
            else:
                # إنشاء الجدول إذا لم يكن موجود
                db.create_all()
                fixed_columns.append('create_school_settings_table')
                print("تم إنشاء جدول school_settings")
        except Exception as e:
            print(f"خطأ في التحقق من جدول school_settings: {e}")
            # محاولة إنشاء الجدول إذا لم يكن موجود
            try:
                db.create_all()
                fixed_columns.append('create_school_settings_table')
                print("تم إنشاء جدول school_settings")
            except Exception as create_error:
                print(f"خطأ في إنشاء الجدول: {create_error}")
        
        # إنشاء إعدادات افتراضية للاستفسارات إذا لم تكن موجودة
        settings_to_create = [
            ('student_inquiries_enabled', '1', 'تفعيل استفسارات الطلاب'),
            ('teacher_inquiries_enabled', '1', 'تفعيل استفسارات المعلمين')
        ]
        
        for setting_key, default_value, description in settings_to_create:
            if not SystemSettings.query.filter_by(setting_key=setting_key).first():
                default_setting = SystemSettings(
                    setting_key=setting_key,
                    setting_value=default_value,
                    description=description
                )
                db.session.add(default_setting)
                fixed_columns.append(f'system_settings_{setting_key}')
        
        # إنشاء إعدادات افتراضية للمدرسة إذا لم تكن موجودة
        try:
            if not SchoolSettings.query.first():
                default_school_settings = SchoolSettings(
                    school_name='مدرسة الواحة',
                    school_address='',
                    school_phone='',
                    school_email='',
                    school_vision='',
                    school_mission='',
                    school_values='',
                    google_maps_url='',
                    youtube_url='',
                    instagram_url='',
                    telegram_url='',
                    snapchat_url='',
                    whatsapp_url='',
                    academic_year='2024-2025',
                    academic_semester='الفصل الدراسي الأول'
                )
                db.session.add(default_school_settings)
                fixed_columns.append('school_settings')
        except Exception as e:
            print(f"خطأ في إنشاء إعدادات المدرسة الافتراضية: {e}")
            # محاولة إنشاء الجدول إذا لم يكن موجود
            try:
                db.create_all()
                fixed_columns.append('create_school_settings_table')
            except Exception as create_error:
                print(f"خطأ في إنشاء الجدول: {create_error}")
        
        if fixed_columns:
            db.session.commit()
            flash(f'تم إصلاح قاعدة البيانات بنجاح. الأعمدة المضافة: {", ".join(fixed_columns)}', 'success')
        else:
            flash('قاعدة البيانات محدثة بالفعل ولا تحتاج إصلاح', 'info')
            
    except Exception as e:
        flash(f'حدث خطأ أثناء إصلاح قاعدة البيانات: {str(e)}', 'danger')
    
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/fix_school_settings')
def fix_school_settings():
    """دالة خاصة لإصلاح جدول إعدادات المدرسة"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        from sqlalchemy import text
        
        # حفظ البيانات الموجودة
        existing_data = None
        try:
            result = db.session.execute(text("SELECT * FROM school_settings LIMIT 1"))
            row = result.fetchone()
            if row:
                # حفظ البيانات الموجودة
                existing_data = {
                    'school_logo': row[1] if len(row) > 1 else None,
                    'school_name': row[2] if len(row) > 2 else 'مدرسة الواحة',
                    'school_address': row[3] if len(row) > 3 else '',
                    'school_phone': row[4] if len(row) > 4 else '',
                    'school_email': row[5] if len(row) > 5 else '',
                    'school_vision': row[6] if len(row) > 6 else '',
                    'school_mission': row[7] if len(row) > 7 else '',
                    'school_values': row[8] if len(row) > 8 else '',
                    'google_maps_url': row[9] if len(row) > 9 else '',
                    'youtube_url': row[10] if len(row) > 10 else '',
                    'instagram_url': row[11] if len(row) > 11 else '',
                    'telegram_url': row[12] if len(row) > 12 else '',
                    'snapchat_url': row[13] if len(row) > 13 else '',
                    'whatsapp_url': row[14] if len(row) > 14 else ''
                }
        except Exception as e:
            print(f"خطأ في قراءة البيانات الموجودة: {e}")
        
        # حذف الجدول القديم
        try:
            db.session.execute(text("DROP TABLE IF EXISTS school_settings"))
            db.session.commit()
            print("تم حذف الجدول القديم")
        except Exception as e:
            print(f"خطأ في حذف الجدول: {e}")
        
        # إنشاء الجدول الجديد
        db.create_all()
        print("تم إنشاء الجدول الجديد")
        
        # إعادة إدخال البيانات مع الحقول الجديدة
        if existing_data:
            new_settings = SchoolSettings(
                school_logo=existing_data['school_logo'],
                school_name=existing_data['school_name'],
                school_address=existing_data['school_address'],
                school_phone=existing_data['school_phone'],
                school_email=existing_data['school_email'],
                school_vision=existing_data['school_vision'],
                school_mission=existing_data['school_mission'],
                school_values=existing_data['school_values'],
                google_maps_url=existing_data['google_maps_url'],
                youtube_url=existing_data['youtube_url'],
                instagram_url=existing_data['instagram_url'],
                telegram_url=existing_data['telegram_url'],
                snapchat_url=existing_data['snapchat_url'],
                whatsapp_url=existing_data['whatsapp_url'],
                academic_year='2024-2025',
                academic_semester='الفصل الدراسي الأول'
            )
        else:
            # إنشاء إعدادات افتراضية جديدة
            new_settings = SchoolSettings(
                school_name='مدرسة الواحة',
                school_address='',
                school_phone='',
                school_email='',
                school_vision='',
                school_mission='',
                school_values='',
                google_maps_url='',
                youtube_url='',
                instagram_url='',
                telegram_url='',
                snapchat_url='',
                whatsapp_url='',
                academic_year='2024-2025',
                academic_semester='الفصل الدراسي الأول'
            )
        
        db.session.add(new_settings)
        db.session.commit()
        
        flash('تم إعادة إنشاء جدول إعدادات المدرسة بنجاح مع الحقول الجديدة! ✅', 'success')
            
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء إعادة إنشاء جدول إعدادات المدرسة: {str(e)}', 'danger')
    
    return redirect(url_for('admin_settings'))

@app.route('/admin/test_database')
def test_database():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        from sqlalchemy import text
        
        # اختبار الاتصال بقاعدة البيانات
        db.session.execute(text("SELECT 1"))
        
        # التحقق من وجود جدول inquiry
        result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='inquiry'"))
        if not result.fetchone():
            flash('جدول inquiry غير موجود في قاعدة البيانات', 'warning')
            return redirect(url_for('admin_dashboard'))
        
        # التحقق من وجود الأعمدة المطلوبة
        result = db.session.execute(text("PRAGMA table_info(inquiry)"))
        columns = [row[1] for row in result.fetchall()]
        
        missing_columns = []
        required_columns = ['student_section', 'student_civil_id', 'student_name', 'student_grade']
        
        for col in required_columns:
            if col not in columns:
                missing_columns.append(col)
        
        if missing_columns:
            flash(f'الأعمدة التالية مفقودة في جدول inquiry: {", ".join(missing_columns)}', 'warning')
        else:
            flash('قاعدة البيانات تعمل بشكل صحيح', 'success')
            
    except Exception as e:
        flash(f'خطأ في الاتصال بقاعدة البيانات: {str(e)}', 'danger')
    
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/create_school_settings_table')
def create_school_settings_table():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # إنشاء جميع الجداول
        db.create_all()
        
        # التحقق من وجود الأعمدة الجديدة وإضافتها إذا لم تكن موجودة
        try:
            result = db.session.execute(text("PRAGMA table_info(school_settings)"))
            columns = [row[1] for row in result.fetchall()]
            
            # إضافة الأعمدة الجديدة إذا لم تكن موجودة
            if 'academic_year' not in columns:
                db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_year VARCHAR(50)"))
                flash('تم إضافة عمود العام الدراسي', 'success')
            
            if 'academic_semester' not in columns:
                db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_semester VARCHAR(50)"))
                flash('تم إضافة عمود الفصل الدراسي', 'success')
            
            if 'school_region' not in columns:
                db.session.execute(text("ALTER TABLE school_settings ADD COLUMN school_region VARCHAR(100)"))
                flash('تم إضافة عمود المنطقة', 'success')
            
            if 'supported_by' not in columns:
                db.session.execute(text("ALTER TABLE school_settings ADD COLUMN supported_by VARCHAR(200)"))
                flash('تم إضافة عمود مدعوم من', 'success')
            
            if 'observer_time' not in columns:
                db.session.execute(text("ALTER TABLE school_settings ADD COLUMN observer_time VARCHAR(50)"))
                flash('تم إضافة عمود وقت الملاحظة', 'success')
        except Exception as e:
            print(f"خطأ في التحقق من أعمدة الجدول: {e}")
        
        # إنشاء إعدادات افتراضية للمدرسة
        if not SchoolSettings.query.first():
            default_school_settings = SchoolSettings(
                school_name='مدرسة الواحة',
                school_address='',
                school_phone='',
                school_email='',
                school_vision='',
                school_mission='',
                school_values='',
                google_maps_url='',
                youtube_url='',
                instagram_url='',
                telegram_url='',
                snapchat_url='',
                whatsapp_url='',
                academic_year='2024-2025',
                academic_semester='الفصل الدراسي الأول',
                school_region='',
                supported_by='',
                observer_time=''
            )
            db.session.add(default_school_settings)
            db.session.commit()
            flash('تم إنشاء جدول إعدادات المدرسة بنجاح! ✅', 'success')
        else:
            # تحديث الإعدادات الموجودة بالقيم الافتراضية للحقول الجديدة
            existing_settings = SchoolSettings.query.first()
            if not existing_settings.academic_year:
                existing_settings.academic_year = '2024-2025'
            if not existing_settings.academic_semester:
                existing_settings.academic_semester = 'الفصل الدراسي الأول'
            if not existing_settings.school_region:
                existing_settings.school_region = ''
            if not existing_settings.supported_by:
                existing_settings.supported_by = ''
            if not existing_settings.observer_time:
                existing_settings.observer_time = ''
            db.session.commit()
            flash('تم تحديث جدول إعدادات المدرسة بنجاح! ✅', 'success')
            
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء إنشاء الجدول: {str(e)}', 'danger')
    
    return redirect(url_for('admin_settings'))

@app.route('/admin/update_school_settings_table')
@login_required
def update_school_settings_table():
    """تحديث جدول school_settings لإضافة الأعمدة الجديدة"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # التحقق من وجود الأعمدة الجديدة وإضافتها إذا لم تكن موجودة
        result = db.session.execute(text("PRAGMA table_info(school_settings)"))
        columns = [row[1] for row in result.fetchall()]
        
        columns_added = []
        
        # إضافة الأعمدة الجديدة إذا لم تكن موجودة
        if 'academic_year' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_year VARCHAR(50)"))
            columns_added.append('العام الدراسي')
        
        if 'academic_semester' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN academic_semester VARCHAR(50)"))
            columns_added.append('الفصل الدراسي')
        
        if 'school_region' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN school_region VARCHAR(100)"))
            columns_added.append('المنطقة')
        
        if 'supported_by' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN supported_by VARCHAR(200)"))
            columns_added.append('مدعوم من')
        
        if 'observer_time' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN observer_time VARCHAR(50)"))
            columns_added.append('وقت الملاحظة')
        
        db.session.commit()
        
        if columns_added:
            flash(f'تم إضافة الأعمدة التالية بنجاح: {", ".join(columns_added)}', 'success')
        else:
            flash('جميع الأعمدة موجودة بالفعل', 'info')
            
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء تحديث الجدول: {str(e)}', 'danger')
        print(f"Error updating table: {e}")
    
    return redirect(url_for('admin_settings'))

@app.route('/admin/clear_all_data')
def clear_all_data():
    """مسح جميع البيانات والملفات مع الحفاظ على الجداول المحددة"""
    if 'role' not in session or session['role'] != 'مشرف':
        flash('غير مصرح لك بالوصول لهذه الصفحة', 'danger')
        return redirect(url_for('admin_dashboard'))
    
    try:
        # قائمة الجداول التي يجب الحفاظ عليها
        protected_tables = ['educational_material', 'school_settings', 'subject', 'user', 'violation']
        
        # الحصول على جميع أسماء الجداول
        result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
        all_tables = [row[0] for row in result.fetchall()]
        
        # حذف جدول student_checkout بشكل صريح (لضمان مسحه حتى إن تغيرت قائمة الجداول)
        try:
            db.session.execute(text("DELETE FROM student_checkout"))
            print("تم حذف بيانات جدول: student_checkout")
        except Exception as e:
            print(f"تعذر حذف جدول student_checkout: {e}")

        # حذف البيانات من الجداول غير المحمية
        deleted_tables = []
        for table in all_tables:
            if table not in protected_tables and table != 'sqlite_sequence':
                try:
                    db.session.execute(text(f"DELETE FROM {table}"))
                    deleted_tables.append(table)
                    print(f"تم حذف بيانات جدول: {table}")
                except Exception as e:
                    print(f"خطأ في حذف جدول {table}: {e}")
        
        print(f"تم حذف البيانات من {len(deleted_tables)} جدول: {', '.join(deleted_tables)}")
        
        # إعادة تعيين عداد التسلسل (إذا كان الجدول موجود)
        try:
            result = db.session.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"))
            if result.fetchone():
                db.session.execute(text("DELETE FROM sqlite_sequence"))
                print("تم إعادة تعيين عداد التسلسل")
        except Exception as e:
            print(f"خطأ في إعادة تعيين عداد التسلسل: {e}")
        
        # حذف الملفات من المجلدات المحددة
        import os
        import shutil
        
        # حذف جميع الملفات من مجلد activities
        activities_path = 'assets/activities'
        deleted_files_count = 0
        if os.path.exists(activities_path):
            for filename in os.listdir(activities_path):
                file_path = os.path.join(activities_path, filename)
                try:
                    if os.path.isfile(file_path):
                        os.remove(file_path)
                        deleted_files_count += 1
                        print(f"تم حذف الملف: {file_path}")
                except Exception as e:
                    print(f"خطأ في حذف الملف {file_path}: {e}")
        
        # حذف جميع الملفات من مجلدات news, stars, students
        image_folders = ['assets/images/news', 'assets/images/stars', 'assets/images/students']
        for folder in image_folders:
            if os.path.exists(folder):
                for filename in os.listdir(folder):
                    file_path = os.path.join(folder, filename)
                    try:
                        if os.path.isfile(file_path):
                            os.remove(file_path)
                            deleted_files_count += 1
                            print(f"تم حذف الملف: {file_path}")
                    except Exception as e:
                        print(f"خطأ في حذف الملف {file_path}: {e}")
        
        print(f"تم حذف {deleted_files_count} ملف من المجلدات")
        
        db.session.commit()
        flash(f'تم مسح جميع البيانات والملفات بنجاح! تم حذف البيانات من {len(deleted_tables)} جدول و {deleted_files_count} ملف.', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء مسح البيانات: {str(e)}', 'danger')
        print(f"خطأ في مسح البيانات: {e}")
    
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/update_school_settings_columns')
def update_school_settings_columns():
    """تحديث أعمدة جدول إعدادات المدرسة لإضافة الحقول الجديدة"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # التحقق من وجود الأعمدة الجديدة وإضافتها إذا لم تكن موجودة
        result = db.session.execute(text("PRAGMA table_info(school_settings)"))
        columns = [row[1] for row in result.fetchall()]
        
        added_columns = []
        
        # إضافة الأعمدة الجديدة إذا لم تكن موجودة
        if 'school_region' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN school_region VARCHAR(100)"))
            added_columns.append('المنطقة')
        
        if 'supported_by' not in columns:
            db.session.execute(text("ALTER TABLE school_settings ADD COLUMN supported_by VARCHAR(200)"))
            added_columns.append('مدعوم من')
        
        db.session.commit()
        
        if added_columns:
            flash(f'تم إضافة الأعمدة الجديدة بنجاح: {", ".join(added_columns)} ✅', 'success')
        else:
            flash('جميع الأعمدة موجودة بالفعل ✅', 'success')
            
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء تحديث الأعمدة: {str(e)}', 'danger')
    
    return redirect(url_for('admin_settings'))

@app.route('/admin/create_activity_log_table')
def create_activity_log_table():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # إنشاء جدول سجل العمليات
        db.create_all()
        flash('تم إنشاء جدول سجل العمليات بنجاح! ✅', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء إنشاء الجدول: {str(e)}', 'danger')
    
    return redirect(url_for('admin_settings'))

@app.route('/admin/activity_log')
def admin_activity_log():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        page = request.args.get('page', 1, type=int)
        operation_filter = request.args.get('operation', '')
        table_filter = request.args.get('table', '')
        user_filter = request.args.get('user', '')
        date_filter = request.args.get('date', '')
        
        # بناء الاستعلام
        query = ActivityLog.query
        
        if operation_filter:
            query = query.filter(ActivityLog.operation_type == operation_filter)
        if table_filter:
            query = query.filter(ActivityLog.table_name == table_filter)
        if user_filter:
            query = query.filter(
                db.or_(
                    ActivityLog.user_name.contains(user_filter),
                    ActivityLog.user_civil_id.contains(user_filter)
                )
            )
        if date_filter:
            # تحويل التاريخ إلى datetime للبحث
            try:
                filter_date = datetime.strptime(date_filter, '%Y-%m-%d')
                next_date = filter_date.replace(hour=23, minute=59, second=59)
                query = query.filter(
                    db.and_(
                        ActivityLog.created_at >= filter_date,
                        ActivityLog.created_at <= next_date
                    )
                )
            except ValueError:
                pass  # تجاهل التاريخ إذا كان غير صحيح
        
        # ترتيب حسب التاريخ (الأحدث أولاً)
        query = query.order_by(ActivityLog.created_at.desc())
        
        # ترقيم الصفحات
        logs = query.paginate(page=page, per_page=50, error_out=False)
        
        # قوائم الفلترة
        operations = db.session.query(ActivityLog.operation_type).distinct().all()
        operations = [op[0] for op in operations]
        
        tables = db.session.query(ActivityLog.table_name).distinct().all()
        tables = [table[0] for table in tables]
        
        users = db.session.query(ActivityLog.user_name).distinct().all()
        users = [user[0] for user in users if user[0]]
        
        school_settings = get_school_settings()
        return render_template('admin_activity_log.html', 
                             logs=logs, 
                             operations=operations, 
                             tables=tables, 
                             users=users,
                             school_settings=school_settings)
                             
    except Exception as e:
        flash(f'حدث خطأ أثناء تحميل سجل العمليات: {str(e)}', 'danger')
        return redirect(url_for('admin_dashboard'))

@app.route('/admin/activity_log/<int:log_id>/details')
def get_activity_log_details(log_id):
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'error': 'غير مصرح'}), 403
    
    try:
        log = ActivityLog.query.get_or_404(log_id)
        
        # تحويل البيانات من JSON إلى dict
        old_data = json.loads(log.old_data) if log.old_data else None
        new_data = json.loads(log.new_data) if log.new_data else None
        
        # تنسيق البيانات للعرض
        details = {
            'id': log.id,
            'operation_type': log.operation_type,
            'table_name': log.table_name,
            'record_id': log.record_id,
            'user_info': {
                'civil_id': log.user_civil_id,
                'name': log.user_name,
                'subject': log.user_subject,
                'job_title': log.user_job_title
            },
            'description': log.description,
            'ip_address': log.ip_address,
            'user_agent': log.user_agent,
            'created_at': log.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            'old_data': old_data,
            'new_data': new_data
        }
        
        return jsonify(details)
        
    except Exception as e:
        return jsonify({'error': f'حدث خطأ: {str(e)}'}), 500

@app.route('/admin/activity_log/clear_all', methods=['POST'])
def clear_all_activity_logs():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    try:
        # حذف جميع السجلات من جدول activity_log
        deleted_count = ActivityLog.query.delete()
        db.session.commit()
        
        return jsonify({
            'success': True, 
            'message': f'تم مسح {deleted_count} سجل بنجاح'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({
            'success': False, 
            'message': f'حدث خطأ أثناء مسح السجلات: {str(e)}'
        }), 500

@app.route('/admin/inquiries')
def admin_inquiries():
    if 'role' in session and (session['role'] == 'مشرف' or session['role'] == 'مشرف محتوى'):
        try:
            page = request.args.get('page', 1, type=int)
            status_filter = request.args.get('status', '')
            type_filter = request.args.get('type', '')
            user_type_filter = request.args.get('user_type', '')
            grade_filter = request.args.get('grade', '')
            section_filter = request.args.get('section', '')
            search_filter = request.args.get('search', '')
            
            # بناء الاستعلام
            query = Inquiry.query
            
            if status_filter:
                query = query.filter(Inquiry.status == status_filter)
            if type_filter:
                query = query.filter(Inquiry.message_type == type_filter)
            if user_type_filter:
                query = query.filter(Inquiry.user_type == user_type_filter)
            if grade_filter:
                query = query.filter(Inquiry.student_grade == grade_filter)
            if section_filter:
                query = query.filter(Inquiry.student_section == section_filter)
            if search_filter:
                query = query.filter(
                    db.or_(
                        Inquiry.title.contains(search_filter),
                        Inquiry.message.contains(search_filter),
                        Inquiry.student_name.contains(search_filter)
                    )
                )
            
            # ترتيب حسب التاريخ (الأحدث أولاً)
            query = query.order_by(Inquiry.submission_date.desc())
            
            # ترقيم الصفحات
            inquiries = query.paginate(page=page, per_page=20, error_out=False)
            
            # إحصائيات
            total_inquiries = Inquiry.query.count()
            pending_inquiries = Inquiry.query.filter_by(status='قيد المراجعة').count()
            responded_inquiries = Inquiry.query.filter_by(status='تم الرد').count()
            unique_students = db.session.query(db.func.count(db.distinct(Inquiry.student_civil_id))).scalar()
            
            # قائمة الصفوف والشعب وأنواع المستخدمين للفلتر
            grades = db.session.query(Inquiry.student_grade).distinct().all()
            grades = [grade[0] for grade in grades]
            
            sections = db.session.query(Inquiry.student_section).distinct().all()
            sections = [section[0] for section in sections]
            
            user_types = db.session.query(Inquiry.user_type).distinct().all()
            user_types = [user_type[0] for user_type in user_types]
            
            # الحصول على حالة تفعيل الاستفسارات
            student_inquiries_enabled = get_system_setting('student_inquiries_enabled', '1')
            teacher_inquiries_enabled = get_system_setting('teacher_inquiries_enabled', '1')
            
            school_settings = get_school_settings()
            current_year = get_kuwait_time().year
            return render_template('admin_inquiries.html', 
                                 inquiries=inquiries,
                                 total_inquiries=total_inquiries,
                                 pending_inquiries=pending_inquiries,
                                 responded_inquiries=responded_inquiries,
                                 unique_students=unique_students,
                                 grades=grades,
                                 sections=sections,
                                 user_types=user_types,
                                 student_inquiries_enabled=student_inquiries_enabled,
                                 teacher_inquiries_enabled=teacher_inquiries_enabled,
                                 school_settings=school_settings,
                                 current_year=current_year)
        except Exception as e:
            # إذا كان هناك خطأ في قاعدة البيانات، عرض رسالة للمشرف
            flash('يوجد مشكلة في قاعدة البيانات. يرجى الضغط على زر "إصلاح قاعدة البيانات" في لوحة التحكم لحل المشكلة.', 'warning')
            return redirect(url_for('admin_dashboard'))
    else:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'danger')
        return redirect(url_for('login'))

@app.route('/admin/inquiries/<int:inquiry_id>')
def get_inquiry(inquiry_id):
    if 'role' in session and (session['role'] == 'مشرف' or session['role'] == 'مشرف محتوى'):
        try:
            inquiry = Inquiry.query.get_or_404(inquiry_id)
            return jsonify({
                'id': inquiry.id,
                'student_name': inquiry.student_name,
                'student_grade': inquiry.student_grade,
                'student_section': inquiry.student_section,
                'message_type': inquiry.message_type,
                'title': inquiry.title,
                'message': inquiry.message,
                'phone': inquiry.phone,
                'status': inquiry.status,
                'response': inquiry.response,
                'submission_date': inquiry.submission_date.strftime('%Y-%m-%d %H:%M'),
                'last_updated': inquiry.last_updated.strftime('%Y-%m-%d %H:%M') if inquiry.response else None
            })
        except Exception as e:
            return jsonify({'error': 'خطأ في قاعدة البيانات'}), 500
    else:
        return jsonify({'error': 'غير مصرح'}), 403

@app.route('/admin/inquiries/<int:inquiry_id>/respond', methods=['POST'])
def respond_to_inquiry(inquiry_id):
    if 'role' in session and (session['role'] == 'مشرف' or session['role'] == 'مشرف محتوى'):
        try:
            inquiry = Inquiry.query.get_or_404(inquiry_id)
            response_text = request.form.get('response', '').strip()
            
            if response_text:
                inquiry.response = response_text
                inquiry.status = 'تم الرد'
                inquiry.is_read = False  # تعيين كغير مقروء عند الرد
                inquiry.last_updated = datetime.utcnow()
                
                db.session.commit()
                flash('تم إرسال الرد بنجاح', 'success')
            else:
                flash('يرجى كتابة رد', 'danger')
        except Exception as e:
            flash('حدث خطأ أثناء حفظ الرد. يرجى التأكد من إصلاح قاعدة البيانات.', 'danger')
    else:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'danger')
    
    return redirect(url_for('admin_inquiries'))

@app.route('/admin/inquiries/delete_all', methods=['POST'])
def delete_all_inquiries():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # الحصول على عدد الاستفسارات قبل الحذف
        inquiries_count = Inquiry.query.count()
        
        # حذف جميع الاستفسارات من قاعدة البيانات
        Inquiry.query.delete()
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='inquiries',
            old_data={'count': inquiries_count},
            description=f'حذف جميع الاستفسارات والشكاوى ({inquiries_count} استفسار)'
        )
        
        flash('تم حذف جميع الاستفسارات والشكاوى بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash('حدث خطأ أثناء حذف الاستفسارات', 'danger')
    
    return redirect(url_for('admin_inquiries'))

@app.route('/admin/inquiries/toggle_student_feature', methods=['POST'])
def toggle_student_inquiries_feature():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        action = request.form.get('action')
        if action == 'enable':
            set_system_setting('student_inquiries_enabled', '1', 'تفعيل استفسارات الطلاب')
            flash('تم تفعيل استفسارات الطلاب بنجاح! 🎉', 'success')
        elif action == 'disable':
            set_system_setting('student_inquiries_enabled', '0', 'إلغاء تفعيل استفسارات الطلاب')
            flash('تم إلغاء تفعيل استفسارات الطلاب بنجاح! 🔒', 'success')
        else:
            flash('إجراء غير صحيح', 'danger')
    except Exception as e:
        flash('حدث خطأ أثناء تحديث الإعدادات', 'danger')
    
    return redirect(url_for('admin_inquiries'))

@app.route('/admin/inquiries/toggle_teacher_feature', methods=['POST'])
def toggle_teacher_inquiries_feature():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        action = request.form.get('action')
        if action == 'enable':
            set_system_setting('teacher_inquiries_enabled', '1', 'تفعيل استفسارات المعلمين')
            flash('تم تفعيل استفسارات المعلمين بنجاح! 🎉', 'success')
        elif action == 'disable':
            set_system_setting('teacher_inquiries_enabled', '0', 'إلغاء تفعيل استفسارات المعلمين')
            flash('تم إلغاء تفعيل استفسارات المعلمين بنجاح! 🔒', 'success')
        else:
            flash('إجراء غير صحيح', 'danger')
    except Exception as e:
        flash('حدث خطأ أثناء تحديث الإعدادات', 'danger')
    
    return redirect(url_for('admin_inquiries'))

@app.route('/admin/settings', methods=['GET', 'POST'])
def admin_settings():
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    try:
        # الحصول على إعدادات المدرسة الحالية
        try:
            school_settings = SchoolSettings.query.first()
        except Exception as e:
            print(f"خطأ في قراءة إعدادات المدرسة: {e}")
            # إذا كان هناك خطأ، توجيه المستخدم لإصلاح قاعدة البيانات
            flash('يبدو أن هناك مشكلة في قاعدة البيانات. يرجى الضغط على زر "إصلاح جدول الإعدادات" أدناه.', 'danger')
            return render_template('admin_settings.html', school_settings=None)
        
        if request.method == 'POST':
            # معالجة رفع الشعار
            logo_file = request.files.get('school_logo')
            logo_filename = None
            
            if logo_file and logo_file.filename:
                try:
                    # التأكد من وجود مجلد الصور
                    images_dir = os.path.join('assets', 'images')
                    if not os.path.exists(images_dir):
                        os.makedirs(images_dir)
                    
                    # حفظ الشعار الجديد
                    logo_filename = secure_filename(logo_file.filename)
                    logo_path = os.path.join(images_dir, logo_filename)
                    logo_file.save(logo_path)
                    
                    # حذف الشعار القديم إذا كان موجود
                    if school_settings and school_settings.school_logo:
                        old_logo_path = os.path.join(images_dir, school_settings.school_logo)
                        if os.path.exists(old_logo_path) and old_logo_path != logo_path:
                            os.remove(old_logo_path)
                except Exception as file_error:
                    print(f"خطأ في معالجة الملف: {file_error}")
                    flash(f'خطأ في معالجة الصورة: {str(file_error)}', 'danger')
                    return render_template('admin_settings.html', school_settings=school_settings)
            elif school_settings:
                logo_filename = school_settings.school_logo
            
            try:
                # تحديث أو إنشاء إعدادات المدرسة
                if school_settings:
                    school_settings.school_logo = logo_filename
                    school_settings.school_name = request.form.get('school_name', '')
                    school_settings.school_address = request.form.get('school_address', '')
                    school_settings.school_phone = request.form.get('school_phone', '')
                    school_settings.school_email = request.form.get('school_email', '')
                    school_settings.school_vision = request.form.get('school_vision', '')
                    school_settings.school_mission = request.form.get('school_mission', '')
                    school_settings.school_values = request.form.get('school_values', '')
                    school_settings.google_maps_url = request.form.get('google_maps_url', '')
                    school_settings.youtube_url = request.form.get('youtube_url', '')
                    school_settings.instagram_url = request.form.get('instagram_url', '')
                    school_settings.telegram_url = request.form.get('telegram_url', '')
                    school_settings.snapchat_url = request.form.get('snapchat_url', '')
                    school_settings.whatsapp_url = request.form.get('whatsapp_url', '')
                    school_settings.academic_year = request.form.get('academic_year', '')
                    school_settings.academic_semester = request.form.get('academic_semester', '')
                    school_settings.school_region = request.form.get('school_region', '')
                    school_settings.supported_by = request.form.get('supported_by', '')
                    school_settings.observer_time = request.form.get('observer_time', '')
                else:
                    school_settings = SchoolSettings(
                        school_logo=logo_filename,
                        school_name=request.form.get('school_name', ''),
                        school_address=request.form.get('school_address', ''),
                        school_phone=request.form.get('school_phone', ''),
                        school_email=request.form.get('school_email', ''),
                        school_vision=request.form.get('school_vision', ''),
                        school_mission=request.form.get('school_mission', ''),
                        school_values=request.form.get('school_values', ''),
                        google_maps_url=request.form.get('google_maps_url', ''),
                        youtube_url=request.form.get('youtube_url', ''),
                        instagram_url=request.form.get('instagram_url', ''),
                        telegram_url=request.form.get('telegram_url', ''),
                        snapchat_url=request.form.get('snapchat_url', ''),
                        whatsapp_url=request.form.get('whatsapp_url', ''),
                        academic_year=request.form.get('academic_year', ''),
                        academic_semester=request.form.get('academic_semester', ''),
                        school_region=request.form.get('school_region', ''),
                        supported_by=request.form.get('supported_by', ''),
                        observer_time=request.form.get('observer_time', '')
                    )
                    db.session.add(school_settings)
                
                db.session.commit()
                flash('تم حفظ إعدادات المدرسة بنجاح! ✅', 'success')
                return redirect(url_for('admin_settings'))
                
            except Exception as db_error:
                db.session.rollback()
                print(f"خطأ في قاعدة البيانات: {db_error}")
                flash(f'خطأ في حفظ البيانات: {str(db_error)}', 'danger')
                return render_template('admin_settings.html', school_settings=school_settings)
        
        return render_template('admin_settings.html', school_settings=school_settings)
        
    except Exception as e:
        print(f"خطأ عام: {e}")
        flash(f'حدث خطأ أثناء حفظ الإعدادات: {str(e)}', 'danger')
        return render_template('admin_settings.html', school_settings=school_settings)

@app.route('/admin/activities', methods=['GET', 'POST'])
def admin_activities():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            name = request.form.get('name')
            description = request.form.get('description')
            activity_date = request.form.get('activity_date')
            media_type = request.form.get('media_type')
            
            if not all([name, description, activity_date, media_type]):
                flash('يرجى ملء جميع الحقول المطلوبة', 'danger')
                return redirect(url_for('admin_activities'))
            
            # التحقق من الملف
            if 'file' not in request.files or request.files['file'].filename == '':
                flash('يرجى اختيار ملف', 'danger')
                return redirect(url_for('admin_activities'))
            
            file = request.files['file']
            
            # التحقق من نوع الملف
            allowed_image_extensions = {'jpg', 'jpeg', 'png'}
            allowed_video_extensions = {'mp4'}
            
            if media_type == 'صورة':
                if not file.filename.lower().endswith(tuple('.' + ext for ext in allowed_image_extensions)):
                    flash('يرجى رفع ملف صورة بصيغة JPEG أو PNG', 'danger')
                    return redirect(url_for('admin_activities'))
            elif media_type == 'فيديو':
                if not file.filename.lower().endswith('.mp4'):
                    flash('يرجى رفع ملف فيديو بصيغة MP4', 'danger')
                    return redirect(url_for('admin_activities'))
            
            # حفظ الملف
            import os
            from werkzeug.utils import secure_filename
            
            # إنشاء مجلد الأنشطة إذا لم يكن موجود
            activities_dir = os.path.join('assets', 'activities')
            os.makedirs(activities_dir, exist_ok=True)
            
            # إنشاء اسم فريد للملف
            timestamp = get_kuwait_time().strftime('%Y%m%d_%H%M%S')
            filename = f"activity_{timestamp}_{secure_filename(file.filename)}"
            file_path = os.path.join(activities_dir, filename)
            
            file.save(file_path)
            
            # إنشاء صورة مصغرة للفيديو إذا كان نوع الوسائط فيديو
            thumbnail_path = None
            if media_type == 'فيديو':
                try:
                    # فتح الفيديو
                    video = cv2.VideoCapture(file_path)
                    if video.isOpened():
                        # أخذ الإطار الأول (أو الإطار في الثانية 1)
                        video.set(cv2.CAP_PROP_POS_MSEC, 1000)  # ثانية واحدة
                        ret, frame = video.read()
                        if ret:
                            # حفظ الصورة المصغرة
                            thumbnail_filename = f"thumb_{timestamp}_{secure_filename(file.filename)}.jpg"
                            thumbnail_path = os.path.join(activities_dir, thumbnail_filename)
                            cv2.imwrite(thumbnail_path, frame)
                            thumbnail_path = thumbnail_filename
                        video.release()
                except Exception as e:
                    print(f"خطأ في إنشاء الصورة المصغرة: {e}")
                    thumbnail_path = None
            
            # إنشاء نشاط جديد
            activity = SchoolActivity(
                name=name,
                description=description,
                activity_date=datetime.strptime(activity_date, '%Y-%m-%d').date(),
                upload_date=datetime.utcnow()
            )
            
            db.session.add(activity)
            db.session.flush()  # للحصول على ID النشاط
            
            # إنشاء سجل الوسائط
            activity_media = ActivityMedia(
                activity_id=activity.id,
                media_type=media_type,
                file_path=filename,
                file_name=file.filename,
                thumbnail_path=thumbnail_path,
                is_primary=True,
                display_order=0
            )
            
            db.session.add(activity_media)
            db.session.commit()
            
            # تسجيل العملية
            log_activity(
                operation_type='إضافة',
                table_name='school_activities',
                record_id=str(activity.id),
                new_data={
                    'id': activity.id,
                    'name': activity.name,
                    'description': activity.description,
                    'activity_date': activity.activity_date.isoformat(),
                    'media_type': media_type,
                    'file_path': filename,
                    'upload_date': activity.upload_date.isoformat() if activity.upload_date else None
                },
                description=f'إضافة نشاط جديد: {activity.name}'
            )
            
            flash('تم رفع النشاط بنجاح', 'success')
            return redirect(url_for('admin_activities'))
            
        except Exception as e:
            flash(f'حدث خطأ أثناء رفع النشاط: {str(e)}', 'danger')
            return redirect(url_for('admin_activities'))
    
    # جلب الأنشطة مع الوسائط المرتبطة
    try:
        query = SchoolActivity.query
        activities = query.order_by(SchoolActivity.activity_date.desc()).all()
        
        # جلب الوسائط لكل نشاط
        for activity in activities:
            activity.media = ActivityMedia.query.filter_by(activity_id=activity.id).order_by(ActivityMedia.display_order).all()
        
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('admin_activities.html', activities=activities, school_settings=school_settings, current_year=current_year)
        
    except Exception as e:
        flash(f'حدث خطأ في عرض الأنشطة: {str(e)}', 'danger')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('admin_activities.html', activities=[], school_settings=school_settings, current_year=current_year)

@app.route('/admin/activities/delete/<int:activity_id>', methods=['POST'])
def delete_activity(activity_id):
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    try:
        activity = SchoolActivity.query.get_or_404(activity_id)
        
        # تسجيل البيانات القديمة قبل الحذف
        old_data = {
            'id': activity.id,
            'name': activity.name,
            'description': activity.description,
            'activity_date': activity.activity_date.isoformat(),
            'upload_date': activity.upload_date.isoformat() if activity.upload_date else None
        }
        
        # حذف جميع الوسائط المرتبطة
        media_list = ActivityMedia.query.filter_by(activity_id=activity_id).all()
        for media in media_list:
            # حذف الملف من الخادم
            file_path = os.path.join('assets', 'activities', media.file_path)
            if os.path.exists(file_path):
                os.remove(file_path)
            
            # حذف الصورة المصغرة إذا كانت موجودة
            if media.thumbnail_path:
                thumbnail_path = os.path.join('assets', 'activities', media.thumbnail_path)
                if os.path.exists(thumbnail_path):
                    os.remove(thumbnail_path)
        
        # حذف النشاط (سيحذف الوسائط تلقائياً بسبب cascade)
        db.session.delete(activity)
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='school_activities',
            record_id=str(activity_id),
            old_data=old_data,
            description=f'حذف نشاط: {old_data["name"]} مع {len(media_list)} ملفات'
        )
        
        flash('تم حذف النشاط بنجاح', 'success')
        
    except Exception as e:
        flash(f'حدث خطأ أثناء حذف النشاط: {str(e)}', 'danger')
    
    return redirect(url_for('admin_activities'))

@app.route('/admin/activities/delete_all', methods=['POST'])
def delete_all_activities():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return redirect(url_for('login'))
    
    try:
        # جلب جميع الأنشطة
        activities = SchoolActivity.query.all()
        activities_count = len(activities)
        total_media_count = 0
        import os
        
        # حذف جميع الوسائط من الخادم
        for activity in activities:
            media_list = ActivityMedia.query.filter_by(activity_id=activity.id).all()
            total_media_count += len(media_list)
            
            for media in media_list:
                # حذف الملف الرئيسي
                file_path = os.path.join('assets', 'activities', media.file_path)
                if os.path.exists(file_path):
                    os.remove(file_path)
                
                # حذف الصورة المصغرة إذا كانت موجودة
                if media.thumbnail_path:
                    thumbnail_path = os.path.join('assets', 'activities', media.thumbnail_path)
                    if os.path.exists(thumbnail_path):
                        os.remove(thumbnail_path)
        
        # حذف جميع الأنشطة من قاعدة البيانات (سيحذف الوسائط تلقائياً)
        SchoolActivity.query.delete()
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='school_activities',
            old_data={'count': activities_count, 'media_count': total_media_count},
            description=f'حذف جميع الأنشطة ({activities_count} نشاط) مع {total_media_count} ملف'
        )
        
        flash('تم حذف جميع الأنشطة بنجاح', 'success')
        
    except Exception as e:
        flash(f'حدث خطأ أثناء حذف الأنشطة: {str(e)}', 'danger')
    
    return redirect(url_for('admin_activities'))

@app.route('/assets/activities/<filename>')
def activity_file(filename):
    return send_from_directory('assets/activities', filename)

@app.route('/activities')
def activities_gallery():
    """صفحة معرض الأنشطة للزوار"""
    try:
        # جلب الأنشطة مع الوسائط المرتبطة
        query = SchoolActivity.query
        activities = query.order_by(SchoolActivity.activity_date.desc()).all()
        
        # جلب الوسائط لكل نشاط
        for activity in activities:
            activity.media = ActivityMedia.query.filter_by(activity_id=activity.id).order_by(ActivityMedia.display_order).all()
        
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        
        return render_template('activities_gallery.html', activities=activities, school_settings=school_settings, current_year=current_year)
        
    except Exception as e:
        flash(f'حدث خطأ في عرض الأنشطة: {str(e)}', 'danger')
        school_settings = get_school_settings()
        current_year = get_kuwait_time().year
        return render_template('activities_gallery.html', activities=[], school_settings=school_settings, current_year=current_year)

@app.route('/mark_inquiry_read/<int:inquiry_id>', methods=['POST'])
def mark_inquiry_read(inquiry_id):
    """تحديث حالة القراءة للاستفسار"""
    try:
        inquiry = Inquiry.query.get_or_404(inquiry_id)
        
        # التحقق من أن المستخدم يملك هذا الاستفسار
        if 'civil_id' in session:
            if inquiry.student_civil_id == session['civil_id']:
                inquiry.is_read = True
                db.session.commit()
                return jsonify({'success': True})
        elif 'student_civil_id' in session:
            if inquiry.student_civil_id == session['student_civil_id']:
                inquiry.is_read = True
                db.session.commit()
                return jsonify({'success': True})
        
        return jsonify({'error': 'غير مصرح'}), 403
    except Exception as e:
        return jsonify({'error': 'خطأ في قاعدة البيانات'}), 500

# مسارات التقويم المدرسي
@app.route('/calendar')
def school_calendar():
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    return render_template('school_calendar.html', school_settings=school_settings, current_year=current_year)

@app.route('/api/calendar/events')
def get_calendar_events():
    """الحصول على جميع أحداث التقويم"""
    events = CalendarEvent.query.all()
    events_data = []
    
    for event in events:
        # FullCalendar يعامل نهاية أحداث اليوم الكامل على أنها حصرية،
        # لذا نُرسل end بزيادة يوم واحد لضمان عرض المدى بشكل صحيح.
        adjusted_end = (event.end_date + timedelta(days=1)) if event.end_date else event.start_date
        events_data.append({
            'id': event.id,
            'title': event.title,
            'start': event.start_date.strftime('%Y-%m-%d'),
            'end': adjusted_end.strftime('%Y-%m-%d'),
            'type': event.event_type,
            'time': event.event_time,
            'location': event.location,
            'description': event.description,
            'grade': event.grade,
            'section': event.section
        })
    
    return jsonify(events_data)

@app.route('/api/calendar/events', methods=['POST'])
def create_calendar_event():
    """إنشاء حدث جديد في التقويم"""
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return jsonify({'error': 'غير مصرح، يجب أن تكون مشرفاً لإضافة أحداث'}), 403
    
    data = request.get_json()
    
    try:
        start_date = datetime.strptime(data['start'], '%Y-%m-%d').date()
        end_date = datetime.strptime(data['end'], '%Y-%m-%d').date()

        # منع إضافة أي حدث (عدا نوع العطلة) خلال أيام الجمعة أو السبت أو ضمن عطلة مسجلة
        if data.get('type') != 'holiday':
            # التحقق من أيام الجمعة والسبت ضمن المدى
            cursor_date = start_date
            while cursor_date <= end_date:
                if cursor_date.weekday() in (4, 5):  # الجمعة=4، السبت=5
                    return jsonify({'error': f'لا يمكن تسجيل حدث في يوم عطلة رسمية (الجمعة/السبت). التاريخ: {cursor_date.strftime("%Y-%m-%d")}' }), 400
                cursor_date += timedelta(days=1)

            # التحقق من التقاطع مع عطلة مسجلة (event_type = holiday)
            overlapping_holiday = CalendarEvent.query.filter(
                CalendarEvent.event_type == 'holiday',
                CalendarEvent.start_date <= end_date,
                CalendarEvent.end_date >= start_date
            ).first()

            if overlapping_holiday:
                return jsonify({'error': f'لا يمكن تسجيل حدث خلال عطلة مسجلة: {overlapping_holiday.title} ({overlapping_holiday.start_date} إلى {overlapping_holiday.end_date})'}), 400

        new_event = CalendarEvent(
            title=data['title'],
            event_type=data['type'],
            start_date=start_date,
            end_date=end_date,
            event_time=data.get('time'),
            location=data.get('location'),
            description=data.get('description'),
            grade=data.get('grade'),
            section=data.get('section')
        )
        
        db.session.add(new_event)
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='إضافة',
            table_name='calendar_events',
            record_id=str(new_event.id),
            new_data={
                'id': new_event.id,
                'title': new_event.title,
                'event_type': new_event.event_type,
                'start_date': new_event.start_date.isoformat(),
                'end_date': new_event.end_date.isoformat(),
                'event_time': new_event.event_time,
                'location': new_event.location,
                'description': new_event.description,
                'grade': new_event.grade,
                'section': new_event.section,
                'created_at': new_event.created_at.isoformat() if new_event.created_at else None,
                'updated_at': new_event.updated_at.isoformat() if new_event.updated_at else None
            },
            description=f'إضافة حدث جديد في التقويم: {new_event.title}'
        )
        
        return jsonify({
            'success': True,
            'message': 'تم إضافة الحدث بنجاح',
            'event': {
                'id': new_event.id,
                'title': new_event.title,
                'start': new_event.start_date.strftime('%Y-%m-%d'),
                'end': (new_event.end_date + timedelta(days=1)).strftime('%Y-%m-%d'),
                'type': new_event.event_type,
                'time': new_event.event_time,
                'location': new_event.location,
                'description': new_event.description,
                'grade': new_event.grade,
                'section': new_event.section
            }
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 400

@app.route('/api/calendar/events/<int:event_id>', methods=['PUT'])
def update_calendar_event(event_id):
    """تحديث حدث في التقويم"""
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return jsonify({'error': 'غير مصرح، يجب أن تكون مشرفاً لتعديل الأحداث'}), 403
    
    event = CalendarEvent.query.get_or_404(event_id)
    data = request.get_json()
    
    try:
        # تسجيل البيانات القديمة قبل التعديل
        old_data = {
            'id': event.id,
            'title': event.title,
            'event_type': event.event_type,
            'start_date': event.start_date.isoformat(),
            'end_date': event.end_date.isoformat(),
            'event_time': event.event_time,
            'location': event.location,
            'description': event.description,
            'grade': event.grade,
            'section': event.section,
            'created_at': event.created_at.isoformat() if event.created_at else None,
            'updated_at': event.updated_at.isoformat() if event.updated_at else None
        }
        
        # التحقق من القيود على العطلات وأيام الجمعة/السبت (عدا أحداث العطلات نفسها)
        new_start = datetime.strptime(data['start'], '%Y-%m-%d').date()
        new_end = datetime.strptime(data['end'], '%Y-%m-%d').date()

        if data.get('type') != 'holiday':
            cursor_date = new_start
            while cursor_date <= new_end:
                if cursor_date.weekday() in (4, 5):
                    return jsonify({'error': f'لا يمكن تعديل الحدث ليقع في يوم عطلة رسمية (الجمعة/السبت). التاريخ: {cursor_date.strftime("%Y-%m-%d")}' }), 400
                cursor_date += timedelta(days=1)

            overlapping_holiday = CalendarEvent.query.filter(
                CalendarEvent.id != event.id,
                CalendarEvent.event_type == 'holiday',
                CalendarEvent.start_date <= new_end,
                CalendarEvent.end_date >= new_start
            ).first()

            if overlapping_holiday:
                return jsonify({'error': f'لا يمكن تعديل الحدث ليتقاطع مع عطلة مسجلة: {overlapping_holiday.title} ({overlapping_holiday.start_date} إلى {overlapping_holiday.end_date})'}), 400

        event.title = data['title']
        event.event_type = data['type']
        event.start_date = new_start
        event.end_date = new_end
        event.event_time = data.get('time')
        event.location = data.get('location')
        event.description = data.get('description')
        event.grade = data.get('grade')
        event.section = data.get('section')
        event.updated_at = datetime.utcnow()
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='تعديل',
            table_name='calendar_events',
            record_id=str(event_id),
            old_data=old_data,
            new_data={
                'id': event.id,
                'title': event.title,
                'event_type': event.event_type,
                'start_date': event.start_date.isoformat(),
                'end_date': event.end_date.isoformat(),
                'event_time': event.event_time,
                'location': event.location,
                'description': event.description,
                'grade': event.grade,
                'section': event.section,
                'created_at': event.created_at.isoformat() if event.created_at else None,
                'updated_at': event.updated_at.isoformat() if event.updated_at else None
            },
            description=f'تعديل حدث في التقويم: {old_data["title"]} إلى {event.title}'
        )
        
        return jsonify({
            'success': True,
            'message': 'تم تحديث الحدث بنجاح'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 400

@app.route('/api/school/settings')
def get_school_settings_api():
    """الحصول على إعدادات المدرسة كـ JSON"""
    school_settings = get_school_settings()
    return jsonify({
        'school_name': school_settings.school_name,
        'school_address': school_settings.school_address,
        'school_phone': school_settings.school_phone,
        'school_email': school_settings.school_email,
        'academic_year': school_settings.academic_year,
        'academic_semester': school_settings.academic_semester
    })

@app.route('/api/calendar/events/<int:event_id>', methods=['DELETE'])
def delete_calendar_event(event_id):
    """حذف حدث من التقويم"""
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return jsonify({'error': 'غير مصرح، يجب أن تكون مشرفاً لحذف الأحداث'}), 403
    
    event = CalendarEvent.query.get_or_404(event_id)
    
    try:
        # تسجيل البيانات القديمة قبل الحذف
        old_data = {
            'id': event.id,
            'title': event.title,
            'event_type': event.event_type,
            'start_date': event.start_date.isoformat(),
            'end_date': event.end_date.isoformat(),
            'event_time': event.event_time,
            'location': event.location,
        'description': event.description,
        'grade': event.grade,
        'section': event.section,
            'created_at': event.created_at.isoformat() if event.created_at else None,
            'updated_at': event.updated_at.isoformat() if event.updated_at else None
        }
        
        db.session.delete(event)
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='calendar_events',
            record_id=str(event_id),
            old_data=old_data,
            description=f'حذف حدث من التقويم: {old_data["title"]}'
        )
        
        return jsonify({
            'success': True,
            'message': 'تم حذف الحدث بنجاح'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 400

@app.route('/admin/activities/upload_multiple', methods=['POST'])
def upload_multiple_activity_files():
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return jsonify({'success': False, 'message': 'غير مصرح لك بهذه العملية'})
    
    try:
        # التحقق من البيانات المطلوبة
        name = request.form.get('name')
        description = request.form.get('description')
        activity_date = request.form.get('activity_date')
        
        if not all([name, description, activity_date]):
            return jsonify({'success': False, 'message': 'يرجى ملء جميع الحقول المطلوبة'})
        
        # التحقق من الملفات
        if 'files[]' not in request.files:
            return jsonify({'success': False, 'message': 'يرجى اختيار ملفات'})
        
        files = request.files.getlist('files[]')
        if not files or all(file.filename == '' for file in files):
            return jsonify({'success': False, 'message': 'يرجى اختيار ملفات صحيحة'})
        
        # التحقق من أنواع الملفات
        allowed_image_extensions = {'jpg', 'jpeg', 'png'}
        allowed_video_extensions = {'mp4', 'avi', 'mov'}
        
        uploaded_files = []
        for file in files:
            if file.filename == '':
                continue
                
            file_extension = file.filename.rsplit('.', 1)[1].lower()
            
            # تحديد نوع الوسائط
            if file_extension in allowed_image_extensions:
                media_type = 'صورة'
            elif file_extension in allowed_video_extensions:
                media_type = 'فيديو'
            else:
                return jsonify({'success': False, 'message': f'نوع الملف {file.filename} غير مدعوم'})
            
            uploaded_files.append({
                'file': file,
                'media_type': media_type,
                'original_name': file.filename
            })
        
        # إنشاء النشاط
        activity = SchoolActivity(
            name=name,
            description=description,
            activity_date=datetime.strptime(activity_date, '%Y-%m-%d').date()
        )
        
        db.session.add(activity)
        db.session.flush()  # للحصول على ID النشاط
        
        # إنشاء مجلد الأنشطة إذا لم يكن موجود
        activities_dir = os.path.join('assets', 'activities')
        os.makedirs(activities_dir, exist_ok=True)
        
        # حفظ الملفات
        for index, file_data in enumerate(uploaded_files):
            file = file_data['file']
            media_type = file_data['media_type']
            original_name = file_data['original_name']
            
            # إنشاء اسم فريد للملف
            timestamp = get_kuwait_time().strftime('%Y%m%d_%H%M%S')
            filename = f"activity_{activity.id}_{timestamp}_{index}_{secure_filename(original_name)}"
            file_path = os.path.join(activities_dir, filename)
            
            file.save(file_path)
            
            # ضغط الصور
            if media_type == 'صورة':
                try:
                    compress_image(file_path)
                except Exception as e:
                    print(f"خطأ في ضغط الصورة: {e}")
            
            # إنشاء صورة مصغرة للفيديو
            thumbnail_path = None
            if media_type == 'فيديو':
                try:
                    video = cv2.VideoCapture(file_path)
                    if video.isOpened():
                        video.set(cv2.CAP_PROP_POS_MSEC, 1000)
                        ret, frame = video.read()
                        if ret:
                            thumbnail_filename = f"thumb_{activity.id}_{timestamp}_{index}.jpg"
                            thumbnail_path = os.path.join(activities_dir, thumbnail_filename)
                            cv2.imwrite(thumbnail_path, frame)
                            thumbnail_path = thumbnail_filename
                        video.release()
                except Exception as e:
                    print(f"خطأ في إنشاء الصورة المصغرة: {e}")
            
            # إنشاء سجل الوسائط
            activity_media = ActivityMedia(
                activity_id=activity.id,
                media_type=media_type,
                file_path=filename,
                file_name=original_name,
                thumbnail_path=thumbnail_path,
                is_primary=(index == 0),  # أول ملف يكون رئيسي
                display_order=index
            )
            
            db.session.add(activity_media)
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='إضافة',
            table_name='school_activities',
            record_id=str(activity.id),
            new_data={
                'id': activity.id,
                'name': activity.name,
                'description': activity.description,
                'activity_date': activity.activity_date.isoformat(),
                'media_count': len(uploaded_files),
                'upload_date': activity.upload_date.isoformat() if activity.upload_date else None
            },
            description=f'إضافة نشاط جديد: {activity.name} مع {len(uploaded_files)} ملفات'
        )
        
        return jsonify({
            'success': True, 
            'message': f'تم رفع النشاط بنجاح مع {len(uploaded_files)} ملفات',
            'activity_id': activity.id
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء رفع النشاط: {str(e)}'})

@app.route('/admin/activities/reorder_media', methods=['POST'])
def reorder_activity_media():
    print("=== بداية reorder_activity_media ===")
    
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        print("خطأ في الصلاحيات")
        return jsonify({'success': False, 'message': 'غير مصرح لك بهذه العملية'})
    
    try:
        data = request.get_json()
        print("البيانات المستلمة:", data)
        
        activity_id = int(data.get('activity_id')) if data.get('activity_id') else None
        media_order = data.get('media_order', [])  # قائمة بترتيب معرفات الوسائط
        primary_media_id = int(data.get('primary_media_id')) if data.get('primary_media_id') else None
        
        print("activity_id:", activity_id)
        print("media_order:", media_order)
        print("primary_media_id:", primary_media_id)
        
        if not activity_id:
            print("معرف النشاط مفقود")
            return jsonify({'success': False, 'message': 'معرف النشاط مطلوب'})
        
        # التحقق من وجود النشاط
        activity = SchoolActivity.query.get(activity_id)
        if not activity:
            print("النشاط غير موجود")
            return jsonify({'success': False, 'message': 'النشاط غير موجود'})
        
        print("النشاط موجود:", activity.name)
        
        # إعادة ترتيب الوسائط
        updated_count = 0
        for index, media_id in enumerate(media_order):
            media_id = int(media_id) if media_id else None
            if not media_id:
                continue
                
            media = ActivityMedia.query.get(media_id)
            if media and media.activity_id == activity_id:
                print(f"تحديث الوسائط {media_id}: display_order={index}, is_primary={media_id == primary_media_id}")
                media.display_order = index
                # تعيين الوسائط كرئيسية أو غير رئيسية
                if media_id == primary_media_id:
                    media.is_primary = True
                else:
                    media.is_primary = False
                updated_count += 1
        
        print(f"تم تحديث {updated_count} وسائط")
        
        db.session.commit()
        print("تم حفظ التغييرات في قاعدة البيانات")
        
        return jsonify({'success': True, 'message': 'تم تحديث ترتيب الوسائط بنجاح'})
        
    except Exception as e:
        print("خطأ في reorder_activity_media:", str(e))
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ: {str(e)}'})

@app.route('/admin/activities/delete_media/<int:media_id>', methods=['POST'])
def delete_activity_media(media_id):
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        return jsonify({'success': False, 'message': 'غير مصرح لك بهذه العملية'})
    
    try:
        media = ActivityMedia.query.get_or_404(media_id)
        activity_id = media.activity_id
        
        # حذف الملف من الخادم
        file_path = os.path.join('assets', 'activities', media.file_path)
        if os.path.exists(file_path):
            os.remove(file_path)
        
        # حذف الصورة المصغرة إذا كانت موجودة
        if media.thumbnail_path:
            thumbnail_path = os.path.join('assets', 'activities', media.thumbnail_path)
            if os.path.exists(thumbnail_path):
                os.remove(thumbnail_path)
        
        db.session.delete(media)
        db.session.commit()
        
        # إذا كان هذا آخر ملف، احذف النشاط أيضاً
        remaining_media = ActivityMedia.query.filter_by(activity_id=activity_id).count()
        if remaining_media == 0:
            activity = SchoolActivity.query.get(activity_id)
            if activity:
                db.session.delete(activity)
                db.session.commit()
                return jsonify({'success': True, 'message': 'تم حذف الوسائط والنشاط بنجاح', 'activity_deleted': True})
        
        return jsonify({'success': True, 'message': 'تم حذف الوسائط بنجاح'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء حذف الوسائط: {str(e)}'})

@app.route('/admin/activities/<int:activity_id>/media')
def get_activity_media(activity_id):
    print(f"=== بداية get_activity_media للنشاط {activity_id} ===")
    
    if 'role' not in session or session['role'] not in ['مشرف', 'مشرف محتوى', 'مشرف قسم']:
        print("خطأ في الصلاحيات")
        return jsonify({'success': False, 'message': 'غير مصرح لك بهذه العملية'})
    
    try:
        activity = SchoolActivity.query.get_or_404(activity_id)
        print(f"النشاط موجود: {activity.name}")
        
        media_list = ActivityMedia.query.filter_by(activity_id=activity_id).order_by(ActivityMedia.display_order).all()
        print(f"عدد الوسائط: {len(media_list)}")
        
        media_data = []
        for media in media_list:
            media_item = {
                'id': media.id,
                'media_type': media.media_type,
                'file_path': media.file_path,
                'file_name': media.file_name,
                'thumbnail_path': media.thumbnail_path,
                'is_primary': media.is_primary,
                'display_order': media.display_order,
                'upload_date': media.upload_date.isoformat() if media.upload_date else None
            }
            media_data.append(media_item)
            print(f"وسائط {media.id}: {media.file_name}, رئيسية: {media.is_primary}")
        
        print("البيانات المرسلة:", media_data)
        
        return jsonify({
            'success': True,
            'media': media_data
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'حدث خطأ: {str(e)}'})

@app.route('/activities/<int:activity_id>/media')
def get_activity_media_public(activity_id):
    """جلب وسائط النشاط للزوار"""
    try:
        activity = SchoolActivity.query.get_or_404(activity_id)
        media_list = ActivityMedia.query.filter_by(activity_id=activity_id).order_by(ActivityMedia.display_order).all()
        
        media_data = []
        for media in media_list:
            media_data.append({
                'id': media.id,
                'media_type': media.media_type,
                'file_path': media.file_path,
                'file_name': media.file_name,
                'thumbnail_path': media.thumbnail_path,
                'is_primary': media.is_primary,
                'display_order': media.display_order,
                'upload_date': media.upload_date.isoformat() if media.upload_date else None
            })
        
        return jsonify({
            'success': True,
            'media': media_data
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'حدث خطأ: {str(e)}'})



# إنشاء قاعدة البيانات إذا لم تكن موجودة
with app.app_context():
    db.create_all()
    
    # التحقق من وجود الأعمدة القديمة وحذفها إذا كانت موجودة
    try:
        inspector = db.inspect(db.engine)
        if 'school_activity' in inspector.get_table_names():
            columns = [col['name'] for col in inspector.get_columns('school_activity')]
            
            # حذف الأعمدة القديمة إذا كانت موجودة
            if 'media_type' in columns:
                db.session.execute(text("ALTER TABLE school_activity DROP COLUMN media_type"))
            if 'file_path' in columns:
                db.session.execute(text("ALTER TABLE school_activity DROP COLUMN file_path"))
            if 'file_name' in columns:
                db.session.execute(text("ALTER TABLE school_activity DROP COLUMN file_name"))
            if 'thumbnail_path' in columns:
                db.session.execute(text("ALTER TABLE school_activity DROP COLUMN thumbnail_path"))
            
            db.session.commit()
            print("تم حذف الأعمدة القديمة من جدول school_activity")
    except Exception as e:
        print(f"خطأ في فحص قاعدة البيانات: {e}")
        db.session.rollback()

# ======================== استبيان نجوم المدرسة ========================
def generate_poll_titles():
    """توليد قائمة عناوين الدورات"""
    current_date = get_kuwait_time()
    current_year = current_date.year
    current_month = current_date.month
    next_year = current_year + 1
    
    # أسماء الشهور بالعربية
    months_arabic = {
        1: 'يناير', 2: 'فبراير', 3: 'مارس', 4: 'أبريل',
        5: 'مايو', 6: 'يونيو', 7: 'يوليو', 8: 'أغسطس',
        9: 'سبتمبر', 10: 'أكتوبر', 11: 'نوفمبر', 12: 'ديسمبر'
    }
    
    titles = []
    
    # إضافة الشهر السابق (مع التعامل مع بداية السنة)
    if current_month > 1:
        # الشهر السابق في نفس السنة
        previous_month = current_month - 1
        previous_year = current_year
    else:
        # الشهر السابق في السنة الماضية (ديسمبر)
        previous_month = 12
        previous_year = current_year - 1
    
    previous_month_name = months_arabic[previous_month]
    titles.append(f"نجوم شهر {previous_month_name} {previous_year}")
    
    # إضافة الشهر الحالي والشهور المتبقية من السنة الحالية
    for month_num in range(current_month, 13):
        month_name = months_arabic[month_num]
        titles.append(f"نجوم شهر {month_name} {current_year}")
    
    # إضافة جميع شهور السنة القادمة
    for month_num in range(1, 13):
        month_name = months_arabic[month_num]
        titles.append(f"نجوم شهر {month_name} {next_year}")
    
    # إضافة بعض الخيارات الإضافية الشائعة
    titles.extend([
        f"نجوم الفصل الدراسي الأول {current_year}-{next_year}",
        f"نجوم الفصل الدراسي الثاني {current_year}-{next_year}",
        f"نجوم العام الدراسي {current_year}-{next_year}"
    ])
    
    return titles

@app.route('/admin/star-survey')
def admin_star_survey():
    """صفحة إدارة استبيان نجوم المدرسة"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    # جلب إعدادات المدرسة
    school_settings = get_school_settings()
    
    # جلب قائمة الصفوف الدراسية من جدول الطلاب
    grades = [row[0] for row in db.session.query(Student.grade).distinct().all()]
    
    # جلب جميع دورات التصويت
    all_polls_raw = StarPoll.query.order_by(StarPoll.created_at.desc()).limit(50).all()
    
    # تحديث حالة الدورات المنتهية تلقائياً
    for poll in all_polls_raw:
        poll.update_status_if_needed()
    
    # تصفية الدورات النشطة فعلياً (بناءً على الوقت وليس status فقط)
    active_polls_raw = [poll for poll in all_polls_raw if poll.get_status() == 'نشطة']
    
    # تجميع الدورات النشطة بناءً على العنوان
    active_polls_grouped = {}
    for poll in active_polls_raw:
        if poll.title not in active_polls_grouped:
            active_polls_grouped[poll.title] = []
        active_polls_grouped[poll.title].append(poll)
    
    # تجميع جميع الدورات بناءً على العنوان
    all_polls_grouped = {}
    for poll in all_polls_raw:
        if poll.title not in all_polls_grouped:
            all_polls_grouped[poll.title] = []
        all_polls_grouped[poll.title].append(poll)
    
    # توليد قائمة عناوين الدورات
    poll_titles = generate_poll_titles()
    
    # جلب البيانات المحفوظة من النموذج السابق (إن وجدت)
    form_data = {
        'keep_title': request.args.get('keep_title', ''),
        'keep_description': request.args.get('keep_description', ''),
        'keep_start': request.args.get('keep_start', ''),
        'keep_end': request.args.get('keep_end', '')
    }
    
    # إضافة متغيرات الوقت الحالي للقوالب
    now = get_kuwait_time()
    
    return render_template('admin_star_survey.html', 
                         school_settings=school_settings,
                         grades=grades,
                         active_polls=active_polls_raw,
                         active_polls_grouped=active_polls_grouped,
                         all_polls=all_polls_raw,
                         all_polls_grouped=all_polls_grouped,
                         poll_titles=poll_titles,
                         form_data=form_data,
                         current_role=session.get('role'),
                         now=now,
                         timedelta=timedelta)

@app.route('/admin/star-survey/create-poll', methods=['POST'])
def create_star_poll():
    """إنشاء دورة تصويت جديدة"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    try:
        # استلام البيانات من النموذج
        data = request.get_json() if request.is_json else request.form
        
        poll_title = data.get('poll_title', '').strip()
        custom_title = data.get('custom_poll_title', '').strip()
        grade = data.get('grade', '').strip()
        description = data.get('description', '').strip()
        start_date_str = data.get('start_date', '').strip()
        end_date_str = data.get('end_date', '').strip()
        
        # استخدام العنوان المخصص إذا تم اختيار "أخرى"
        if poll_title == '__custom__':
            poll_title = custom_title
        
        # التحقق من البيانات المطلوبة
        if not all([poll_title, grade, start_date_str, end_date_str]):
            return jsonify({'success': False, 'message': 'جميع الحقول مطلوبة ما عدا الوصف'})
        
        # تحويل التواريخ
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%dT%H:%M')
            end_date = datetime.strptime(end_date_str, '%Y-%m-%dT%H:%M')
            
            # حفظ الوقت المختار كما هو بدون تعديل
            
        except ValueError:
            return jsonify({'success': False, 'message': 'تنسيق التاريخ غير صحيح'})
        
        # التحقق من منطقية التواريخ
        if end_date <= start_date:
            return jsonify({'success': False, 'message': 'تاريخ النهاية يجب أن يكون بعد تاريخ البداية'})
        
        # التحقق من عدم وجود دورة نشطة لنفس الصف
        # تحويل الوقت الحالي إلى naive datetime للمقارنة مع قاعدة البيانات
        current_time = get_kuwait_time().replace(tzinfo=None)
        existing_poll = StarPoll.query.filter_by(
            grade=grade, 
            status='active'
        ).filter(
            StarPoll.end_date > current_time
        ).first()
        
        if existing_poll:
            return jsonify({'success': False, 'message': f'يوجد دورة تصويت نشطة بالفعل للصف {grade}. يجب انتهاؤها أولاً'})
        
        # إنشاء دورة التصويت الجديدة
        new_poll = StarPoll(
            title=poll_title,
            grade=grade,
            description=description if description else None,
            start_date=start_date,
            end_date=end_date,
            status='active',
            created_by=session.get('name', 'مجهول')
        )
        
        db.session.add(new_poll)
        db.session.commit()
        
        # تسجيل العملية في سجل الأنشطة
        log_activity(
            operation_type='إضافة',
            table_name='star_polls',
            record_id=str(new_poll.id),
            new_data={
                'title': poll_title,
                'grade': grade,
                'start_date': start_date_str,
                'end_date': end_date_str
            },
            description=f'تم إنشاء دورة تصويت جديدة: {poll_title} للصف {grade}'
        )
        
        return jsonify({
            'success': True, 
            'message': f'تم إنشاء دورة التصويت "{poll_title}" بنجاح!',
            'poll': {
                'id': new_poll.id,
                'title': poll_title,
                'grade': grade,
                'start_date': start_date.strftime('%d/%m/%Y - %H:%M'),
                'end_date': end_date.strftime('%d/%m/%Y - %H:%M'),
                'status': new_poll.get_status(),
                'time_remaining': new_poll.time_remaining(),
                'description': description
            },
            'form_data': {
                'keep_title': poll_title,
                'keep_description': description,
                'keep_start': start_date_str,
                'keep_end': end_date_str
            }
        })
        
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في إنشاء دورة التصويت: {str(e)}")
        return jsonify({'success': False, 'message': 'حدث خطأ أثناء إنشاء دورة التصويت. حاول مرة أخرى'})





@app.route('/admin/star-survey/export/<format>')
def export_star_results(format):
    """تصدير نتائج التصويت"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    # هذا المسار للتطوير المستقبلي
    flash(f'سيتم إضافة تصدير {format.upper()} قريباً', 'info')
    return redirect(url_for('admin_star_survey'))

@app.route('/admin/star-survey/edit/<int:poll_id>')
def edit_star_poll(poll_id):
    """صفحة تعديل دورة التصويت"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    poll = StarPoll.query.get_or_404(poll_id)
    
    # يمكن تعديل جميع الدورات بغض النظر عن حالتها
    # (قادمة، نشطة، منتهية، معطلة)
    
    school_settings = get_school_settings()
    poll_titles = generate_poll_titles()
    
    return render_template('edit_star_poll.html',
                         poll=poll,
                         school_settings=school_settings,
                         poll_titles=poll_titles,
                         timedelta=timedelta)

@app.route('/admin/star-survey/update/<int:poll_id>', methods=['POST'])
def update_star_poll(poll_id):
    """تحديث دورة التصويت"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return redirect(url_for('login'))
    
    poll = StarPoll.query.get_or_404(poll_id)
    
    # يمكن تعديل جميع الدورات بغض النظر عن حالتها
    # (قادمة، نشطة، منتهية، معطلة)
    
    try:
        # احتفظ بالبيانات القديمة للسجل
        old_data = {
            'title': poll.title,
            'grade': poll.grade,
            'description': poll.description,
            'start_date': poll.start_date.strftime('%Y-%m-%dT%H:%M'),
            'end_date': poll.end_date.strftime('%Y-%m-%dT%H:%M')
        }
        
        # استلام البيانات الجديدة
        poll_title = request.form.get('poll_title', '').strip()
        custom_title = request.form.get('custom_poll_title', '').strip()
        grade = request.form.get('grade', '').strip()
        description = request.form.get('description', '').strip()
        start_date_str = request.form.get('start_date', '').strip()
        end_date_str = request.form.get('end_date', '').strip()
        
        # استخدام العنوان المخصص إذا تم اختيار "أخرى"
        if poll_title == '__custom__':
            poll_title = custom_title
        
        # التحقق من البيانات المطلوبة
        if not all([poll_title, grade, start_date_str, end_date_str]):
            flash('جميع الحقول مطلوبة ما عدا الوصف', 'danger')
            return redirect(url_for('edit_star_poll', poll_id=poll_id))
        
        # تحويل التواريخ
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%dT%H:%M')
            end_date = datetime.strptime(end_date_str, '%Y-%m-%dT%H:%M')
            
            # حفظ التواريخ كما هي بدون إضافة ساعات
            # (التواريخ في قاعدة البيانات تكون بالفعل بالوقت المحلي)
        except ValueError:
            flash('تنسيق التاريخ غير صحيح', 'danger')
            return redirect(url_for('edit_star_poll', poll_id=poll_id))
        
        if end_date <= start_date:
            flash('تاريخ النهاية يجب أن يكون بعد تاريخ البداية', 'danger')
            return redirect(url_for('edit_star_poll', poll_id=poll_id))
        
        # تحديث البيانات
        poll.title = poll_title
        poll.grade = grade
        poll.description = description if description else None
        poll.start_date = start_date
        poll.end_date = end_date
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='تعديل',
            table_name='star_polls',
            record_id=str(poll_id),
            old_data=old_data,
            new_data={
                'title': poll_title,
                'grade': grade,
                'description': description,
                'start_date': start_date_str,
                'end_date': end_date_str
            },
            description=f'تم تعديل دورة التصويت: {poll_title}'
        )
        
        flash(f'تم تعديل دورة التصويت "{poll_title}" بنجاح!', 'success')
        return redirect(url_for('admin_star_survey'))
        
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في تعديل دورة التصويت: {str(e)}")
        flash('حدث خطأ أثناء تعديل دورة التصويت. حاول مرة أخرى', 'danger')
        return redirect(url_for('edit_star_poll', poll_id=poll_id))

@app.route('/admin/star-survey/delete/<int:poll_id>', methods=['POST'])
def delete_star_poll(poll_id):
    """حذف دورة التصويت"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    poll = StarPoll.query.get(poll_id)
    if not poll:
        return jsonify({'success': False, 'message': 'دورة التصويت غير موجودة'})
    
    try:
        # احتفظ بالبيانات للسجل
        poll_data = {
            'title': poll.title,
            'grade': poll.grade,
            'description': poll.description,
            'start_date': poll.start_date.strftime('%Y-%m-%d %H:%M'),
            'end_date': poll.end_date.strftime('%Y-%m-%d %H:%M'),
            'status': poll.status
        }
        
        # حذف الدورة
        db.session.delete(poll)
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='star_polls',
            record_id=str(poll_id),
            old_data=poll_data,
            description=f'تم حذف دورة التصويت: {poll_data["title"]}'
        )
        
        return jsonify({
            'success': True, 
            'message': f'تم حذف دورة التصويت "{poll_data["title"]}" بنجاح!',
            'deleted_poll_id': poll_id,
            'poll_title': poll_data['title'],
            'poll_grade': poll_data['grade']
        })
        
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في حذف دورة التصويت: {str(e)}")
        return jsonify({'success': False, 'message': 'حدث خطأ أثناء حذف دورة التصويت. حاول مرة أخرى'})

@app.route('/admin/star-survey/reactivate-poll/<int:poll_id>', methods=['POST'])
def reactivate_star_poll(poll_id):
    """إعادة تفعيل دورة التصويت المنتهية"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    poll = StarPoll.query.get(poll_id)
    if not poll:
        return jsonify({'success': False, 'message': 'دورة التصويت غير موجودة'})
    
    try:
        # التحقق من أن الدورة منتهية
        if poll.get_status() != 'منتهية':
            return jsonify({'success': False, 'message': 'يمكن إعادة تفعيل الدورات المنتهية فقط'})
        
        # احتفظ بالبيانات القديمة للسجل
        old_data = {
            'title': poll.title,
            'grade': poll.grade,
            'status': poll.get_status(),
            'start_date': poll.start_date.strftime('%Y-%m-%d %H:%M'),
            'end_date': poll.end_date.strftime('%Y-%m-%d %H:%M')
        }
        
        # إعادة تعيين التواريخ لتكون نشطة مرة أخرى
        now = get_kuwait_time()
        poll.start_date = now + timedelta(minutes=5)  # تبدأ بعد 5 دقائق
        poll.end_date = now + timedelta(hours=24)    # تنتهي بعد 24 ساعة
        
        # تحديث الحالة
        poll.status = 'active'
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='إعادة تفعيل',
            table_name='star_polls',
            record_id=str(poll_id),
            old_data=old_data,
            new_data={
                'title': poll.title,
                'grade': poll.grade,
                'status': 'نشطة',
                'start_date': poll.start_date.strftime('%Y-%m-%d %H:%M'),
                'end_date': poll.end_date.strftime('%Y-%m-%d %H:%M')
            },
            description=f'تم إعادة تفعيل دورة التصويت: {poll.title}'
        )
        
        return jsonify({
            'success': True, 
            'message': f'تم إعادة تفعيل دورة التصويت "{poll.title}" بنجاح! الدورة نشطة الآن وتبدأ خلال 5 دقائق.',
            'poll_id': poll_id,
            'poll_title': poll.title,
            'poll_grade': poll.grade
        })
        
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في إعادة تفعيل دورة التصويت: {str(e)}")
        return jsonify({'success': False, 'message': 'حدث خطأ أثناء إعادة تفعيل دورة التصويت. حاول مرة أخرى'})

@app.route('/admin/star-survey/delete-all', methods=['POST'])
def delete_all_star_polls():
    """حذف جميع دورات التصويت"""
    if 'role' not in session or (session['role'] != 'مشرف' and session['role'] != 'مشرف محتوى'):
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    try:
        # جلب جميع دورات التصويت
        all_polls = StarPoll.query.all()
        
        if not all_polls:
            return jsonify({'success': False, 'message': 'لا توجد دورات تصويت للحذف'})
        
        # احتفظ بالبيانات للسجل
        polls_data = []
        for poll in all_polls:
            polls_data.append({
                'id': poll.id,
                'title': poll.title,
                'grade': poll.grade,
                'status': poll.status
            })
        
        # حذف جميع الدورات
        count = len(all_polls)
        for poll in all_polls:
            db.session.delete(poll)
        
        db.session.commit()
        
        # تسجيل العملية
        log_activity(
            operation_type='حذف',
            table_name='star_polls',
            record_id='bulk_delete',
            old_data={'polls': polls_data, 'count': count},
            description=f'تم حذف جميع دورات التصويت ({count} دورة)'
        )
        
        return jsonify({
            'success': True, 
            'message': f'تم حذف جميع دورات التصويت بنجاح! ({count} دورة)',
            'deleted_count': count
        })
        
    except Exception as e:
        db.session.rollback()
        print(f"خطأ في حذف جميع دورات التصويت: {str(e)}")
        return jsonify({'success': False, 'message': 'حدث خطأ أثناء حذف دورات التصويت. حاول مرة أخرى'})

# ========== route الإحصائيات الحقيقية ==========

@app.route('/admin/star-survey/get-stats', methods=['GET'])
def get_star_survey_stats():
    """جلب الإحصائيات الحقيقية لدورات التصويت"""
    # السماح لجميع المديرين والمشرفين بالوصول
    allowed_roles = ['مدير', 'مشرف', 'مشرف محتوى']
    if 'role' not in session or session['role'] not in allowed_roles:
        return jsonify({'success': False, 'message': f'غير مصرح. الدور الحالي: {session.get("role", "غير محدد")}'}), 403
    
    try:
        # جلب جميع دورات التصويت
        all_polls = StarPoll.query.all()
        print(f"عدد دورات التصويت: {len(all_polls)}")
        
        # جلب جميع الترشيحات
        all_nominations = StarNomination.query.all()
        print(f"عدد الترشيحات: {len(all_nominations)}")
        
        # إحصائيات عامة
        total_polls = len(all_polls)
        total_nominations = len(all_nominations)
        active_polls = len([p for p in all_polls if p.get_status() == 'نشطة'])
        
        # التحقق من وجود بيانات
        if total_polls == 0:
            return jsonify({
                'success': True,
                'general_stats': {
                    'total_polls': 0,
                    'total_nominations': 0,
                    'active_polls': 0,
                    'unique_students': 0,
                    'unique_teachers': 0
                },
                'stats_by_title_grade': [],
                'chart_data': {
                    'polls_by_title': {},
                    'nominations_by_grade': {},
                    'top_students_overall': [],
                    'criteria_averages': []
                }
            })
        
        # إحصائيات حسب العنوان والمرحلة
        stats_by_title_grade = {}
        
        for poll in all_polls:
            key = f"{poll.title}_{poll.grade}"
            
            if key not in stats_by_title_grade:
                stats_by_title_grade[key] = {
                    'title': poll.title,
                    'grade': poll.grade,
                    'polls_count': 0,
                    'nominations_count': 0,
                    'students': {},
                    'teachers_count': 0,
                    'avg_scores': {
                        'academic_excellence': 0,
                        'behavior_discipline': 0,
                        'activity_participation': 0,
                        'peer_cooperation': 0,
                        'attendance': 0
                    }
                }
            
            stats_by_title_grade[key]['polls_count'] += 1
            
            # جلب ترشيحات هذه الدورة
            poll_nominations = [n for n in all_nominations if n.poll_id == poll.id]
            
            for nom in poll_nominations:
                stats_by_title_grade[key]['nominations_count'] += 1
                
                # تجميع نقاط الطلاب
                student_key = nom.student_civil_id
                if student_key not in stats_by_title_grade[key]['students']:
                    stats_by_title_grade[key]['students'][student_key] = {
                        'name': nom.student_name,
                        'civil_id': nom.student_civil_id,
                        'section': nom.section,  # إضافة معلومات الشعبة
                        'total_score': 0,
                        'nominations_count': 0,
                        'teachers': [],
                        'scores': {
                            'academic_excellence': 0,
                            'behavior_discipline': 0,
                            'activity_participation': 0,
                            'peer_cooperation': 0,
                            'attendance': 0
                        }
                    }
                
                student_data = stats_by_title_grade[key]['students'][student_key]
                student_data['total_score'] += nom.get_total_score()
                student_data['nominations_count'] += 1
                if nom.teacher_civil_id and nom.teacher_civil_id not in student_data['teachers']:
                    student_data['teachers'].append(nom.teacher_civil_id)
                
                # تجميع النقاط حسب المعيار
                student_data['scores']['academic_excellence'] += nom.academic_excellence or 0
                student_data['scores']['behavior_discipline'] += nom.behavior_discipline or 0
                student_data['scores']['activity_participation'] += nom.activity_participation or 0
                student_data['scores']['peer_cooperation'] += nom.peer_cooperation or 0
                student_data['scores']['attendance'] += nom.attendance or 0
        
        # حساب المتوسطات وترتيب الطلاب
        for key, stats in stats_by_title_grade.items():
            unique_teachers = []
            for nom in all_nominations:
                for p in all_polls:
                    if p.id == nom.poll_id and p.title == stats['title'] and p.grade == stats['grade']:
                        if nom.teacher_civil_id and nom.teacher_civil_id not in unique_teachers:
                            unique_teachers.append(nom.teacher_civil_id)
                        break
            stats['teachers_count'] = len(unique_teachers)
            
            # حساب متوسط النقاط لكل طالب
            for student_data in stats['students'].values():
                if student_data['nominations_count'] > 0:
                    student_data['average_score'] = student_data['total_score'] / student_data['nominations_count']
                    for criterion in student_data['scores']:
                        student_data['scores'][criterion] = student_data['scores'][criterion] / student_data['nominations_count']
                else:
                    student_data['average_score'] = 0
            
            # ترتيب الطلاب حسب المجموع الكلي
            stats['ranked_students'] = sorted(
                stats['students'].values(), 
                key=lambda x: x['total_score'], 
                reverse=True
            )[:10]  # أفضل 10 طلاب
            
            # حساب المتوسطات العامة
            if stats['nominations_count'] > 0:
                all_scores = {
                    'academic_excellence': [],
                    'behavior_discipline': [],
                    'activity_participation': [],
                    'peer_cooperation': [],
                    'attendance': []
                }
                
                poll_ids = [p.id for p in all_polls if p.title == stats['title'] and p.grade == stats['grade']]
                relevant_nominations = [n for n in all_nominations if n.poll_id in poll_ids]
                
                for nom in relevant_nominations:
                    if nom.academic_excellence is not None:
                        all_scores['academic_excellence'].append(nom.academic_excellence)
                    if nom.behavior_discipline is not None:
                        all_scores['behavior_discipline'].append(nom.behavior_discipline)
                    if nom.activity_participation is not None:
                        all_scores['activity_participation'].append(nom.activity_participation)
                    if nom.peer_cooperation is not None:
                        all_scores['peer_cooperation'].append(nom.peer_cooperation)
                    if nom.attendance is not None:
                        all_scores['attendance'].append(nom.attendance)
                
                for criterion, scores in all_scores.items():
                    if scores:
                        stats['avg_scores'][criterion] = sum(scores) / len(scores)
        
        # تحضير البيانات للرسوم البيانية
        chart_data = {
            'polls_by_title': {},
            'nominations_by_grade': {},
            'top_students_overall': [],
            'criteria_averages': []
        }
        
        # إحصائيات حسب العنوان
        for title_grade, stats in stats_by_title_grade.items():
            title = stats['title']
            if title not in chart_data['polls_by_title']:
                chart_data['polls_by_title'][title] = 0
            chart_data['polls_by_title'][title] += stats['nominations_count']
        
        # إحصائيات حسب المرحلة
        for title_grade, stats in stats_by_title_grade.items():
            grade = stats['grade']
            if grade not in chart_data['nominations_by_grade']:
                chart_data['nominations_by_grade'][grade] = 0
            chart_data['nominations_by_grade'][grade] += stats['nominations_count']
        
        # أفضل الطلاب عموماً
        all_students = {}
        for stats in stats_by_title_grade.values():
            for student in stats['students'].values():
                civil_id = student['civil_id']
                if civil_id not in all_students:
                    all_students[civil_id] = {
                        'name': student['name'],
                        'civil_id': civil_id,
                        'total_score': 0,
                        'nominations_count': 0
                    }
                all_students[civil_id]['total_score'] += student['total_score']
                all_students[civil_id]['nominations_count'] += student['nominations_count']
        
        chart_data['top_students_overall'] = sorted(
            all_students.values(), 
            key=lambda x: x['total_score'], 
            reverse=True
        )[:10]
        
        # متوسطات المعايير
        if all_nominations:
            # حساب المتوسطات مع تجاهل القيم None
            academic_scores = [n.academic_excellence for n in all_nominations if n.academic_excellence is not None]
            behavior_scores = [n.behavior_discipline for n in all_nominations if n.behavior_discipline is not None]
            activity_scores = [n.activity_participation for n in all_nominations if n.activity_participation is not None]
            cooperation_scores = [n.peer_cooperation for n in all_nominations if n.peer_cooperation is not None]
            attendance_scores = [n.attendance for n in all_nominations if n.attendance is not None]
            
            chart_data['criteria_averages'] = [
                {
                    'criterion': 'التميز الأكاديمي',
                    'average': sum(academic_scores) / len(academic_scores) if academic_scores else 0
                },
                {
                    'criterion': 'السلوك والانضباط',
                    'average': sum(behavior_scores) / len(behavior_scores) if behavior_scores else 0
                },
                {
                    'criterion': 'المشاركة في الأنشطة',
                    'average': sum(activity_scores) / len(activity_scores) if activity_scores else 0
                },
                {
                    'criterion': 'التعاون مع الزملاء',
                    'average': sum(cooperation_scores) / len(cooperation_scores) if cooperation_scores else 0
                },
                {
                    'criterion': 'الحضور',
                    'average': sum(attendance_scores) / len(attendance_scores) if attendance_scores else 0
                }
            ]
        
        return jsonify({
            'success': True,
            'general_stats': {
                'total_polls': total_polls,
                'total_nominations': total_nominations,
                'active_polls': active_polls,
                'unique_students': len(all_students) if 'all_students' in locals() else 0,
                'unique_teachers': len(list(set(n.teacher_civil_id for n in all_nominations if n.teacher_civil_id))) if all_nominations else 0
            },
            'stats_by_title_grade': list(stats_by_title_grade.values()),
            'chart_data': chart_data
        })
        
    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        print(f"خطأ في جلب الإحصائيات: {str(e)}")
        print(f"تفاصيل الخطأ: {error_details}")
        return jsonify({
            'success': False, 
            'message': f'حدث خطأ أثناء جلب الإحصائيات: {str(e)}',
            'debug': error_details if app.debug else None
        })

@app.route('/admin/star-survey/test-stats', methods=['GET'])
def test_star_survey_stats():
    """اختبار بسيط للإحصائيات"""
    try:
        poll_count = StarPoll.query.count()
        nomination_count = StarNomination.query.count()
        
        return jsonify({
            'success': True,
            'message': 'تم تحميل الإحصائيات بنجاح',
            'test_data': {
                'polls': poll_count,
                'nominations': nomination_count
            }
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'خطأ في الاختبار: {str(e)}'
        })

@app.route('/admin/star-survey/clear-all-data', methods=['POST'])
@login_required
def clear_all_star_survey_data():
    """مسح جميع البيانات من جداول التصويت"""
    try:
        # التحقق من الصلاحيات
        if session.get('role') not in ['مدير', 'مشرف', 'مشرف محتوى']:
            return jsonify({'success': False, 'message': 'ليس لديك صلاحية لتنفيذ هذا الإجراء'})
        
        # مسح جميع البيانات من جدول الترشيحات
        StarNomination.query.delete()
        
        # مسح جميع البيانات من جدول التصويت
        StarPoll.query.delete()
        
        # حفظ التغييرات
        db.session.commit()
        
        return jsonify({
            'success': True, 
            'message': 'تم مسح جميع البيانات بنجاح'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء مسح البيانات: {str(e)}'})

@app.route('/admin/star-survey/toggle-poll/<int:poll_id>', methods=['POST'])
@login_required
def toggle_poll_status(poll_id):
    """تبديل حالة دورة التصويت (إيقاف/تفعيل)"""
    try:
        # التحقق من الصلاحيات
        if session.get('role') not in ['مدير', 'مشرف', 'مشرف محتوى']:
            return jsonify({'success': False, 'message': 'ليس لديك صلاحية لتنفيذ هذا الإجراء'})
        
        # البحث عن الدورة
        poll = StarPoll.query.get_or_404(poll_id)
        
        # تبديل الحالة
        if poll.status == 'active':
            poll.status = 'paused'
            message = f'تم إيقاف دورة التصويت: {poll.title} - {poll.grade}'
        else:
            poll.status = 'active'
            message = f'تم تفعيل دورة التصويت: {poll.title} - {poll.grade}'
        
        # حفظ التغييرات
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': message,
            'new_status': poll.status,
            'poll_id': poll_id
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({
            'success': False,
            'message': f'حدث خطأ أثناء تبديل حالة الدورة: {str(e)}'
        })

@app.route('/admin/star-survey/export-pdf', methods=['GET'])
def export_star_survey_pdf():
    """تصدير إحصائيات نجوم المدرسة إلى PDF"""
    # السماح لجميع المديرين والمشرفين بالوصول
    allowed_roles = ['مدير', 'مشرف', 'مشرف محتوى']
    if 'role' not in session or session['role'] not in allowed_roles:
        return redirect(url_for('login'))
    
    # جلب عنوان الدورة المحدد من المعاملات
    selected_title = request.args.get('title')
    
    try:
        # Import reportlab components (reportlab is installed and working)
        from reportlab.lib.pagesizes import A4, landscape  # type: ignore
        from reportlab.lib import colors  # type: ignore
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle  # type: ignore
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak  # type: ignore
        from reportlab.lib.units import inch  # type: ignore
        from reportlab.pdfbase import pdfmetrics  # type: ignore
        from reportlab.pdfbase.ttfonts import TTFont  # type: ignore
        from io import BytesIO
        import os
        
        # دالة معالجة النص العربي مع حل احتياطي
        def process_arabic_text(text):
            """معالجة النص العربي للعرض الصحيح في PDF"""
            if not text:
                return ""
            try:
                # محاولة استيراد مكتبات معالجة النص العربي
                import arabic_reshaper
                from bidi.algorithm import get_display
                
                # إعادة تشكيل النص العربي
                reshaped_text = arabic_reshaper.reshape(str(text))
                # تطبيق اتجاه RTL
                bidi_text = get_display(reshaped_text)
                return bidi_text
            except ImportError as ie:
                print(f"مكتبات معالجة العربية غير متوفرة: {ie}")
                # حل احتياطي: إرجاع النص كما هو
                return str(text)
            except Exception as e:
                print(f"خطأ في معالجة النص العربي: {e}")
                return str(text)
        
        # إنشاء buffer للـ PDF
        buffer = BytesIO()
        
        # إعداد المستند
        doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), rightMargin=30, leftMargin=30, 
                               topMargin=30, bottomMargin=30)
        
        # جلب البيانات باستدعاء الدالة مباشرة
        with app.test_client() as client:
            with client.session_transaction() as sess:
                # نسخ بيانات الجلسة الحالية
                for key, value in session.items():
                    sess[key] = value
            
            stats_response = client.get('/admin/star-survey/get-stats')
            stats_data = stats_response.get_json()
        
        if not stats_data or not stats_data.get('success'):
            return jsonify({'success': False, 'message': f'فشل في جلب البيانات: {stats_data.get("message", "خطأ غير معروف") if stats_data else "لا توجد بيانات"}'})
        
        general_stats = stats_data['general_stats']
        stats_by_title_grade = stats_data['stats_by_title_grade']
        
        # فلترة البيانات حسب العنوان المحدد (إن وجد)
        if selected_title:
            stats_by_title_grade = [s for s in stats_by_title_grade if s['title'] == selected_title]
            
            # إعادة حساب الإحصائيات العامة للعنوان المحدد
            if stats_by_title_grade:
                total_nominations = sum(s['nominations_count'] for s in stats_by_title_grade)
                unique_students = len(set(student['name'] for s in stats_by_title_grade for student in s.get('ranked_students', [])))
                unique_teachers = len(set(teacher for s in stats_by_title_grade for student in s.get('ranked_students', []) for teacher in student.get('teachers', [])))
                
                general_stats = {
                    'total_polls': len(stats_by_title_grade),
                    'total_nominations': total_nominations,
                    'active_polls': len(stats_by_title_grade),
                    'unique_students': unique_students,
                    'unique_teachers': unique_teachers
                }
            else:
                # لا توجد بيانات للعنوان المحدد
                return jsonify({'success': False, 'message': f'لا توجد بيانات للدورة: {selected_title}'})
        
        # إعداد المحتوى
        story = []
        styles = getSampleStyleSheet()
        
        # إعداد خط بسيط مع معالج النص العربي
        arabic_font = 'Helvetica'  # خط افتراضي
        try:
            import platform
            if platform.system() == "Windows":
                # استخدام Arial أو Tahoma - خطوط مضمونة على Windows
                font_candidates = [
                    ("C:/Windows/Fonts/arial.ttf", "Arial"),
                    ("C:/Windows/Fonts/tahoma.ttf", "Tahoma"),
                    ("C:/Windows/Fonts/calibri.ttf", "Calibri")
                ]
                
                for font_path, font_name in font_candidates:
                    if os.path.exists(font_path):
                        try:
                            pdfmetrics.registerFont(TTFont('ArabicFont', font_path))
                            arabic_font = 'ArabicFont'
                            print(f"تم تحميل الخط: {font_name}")
                            break
                        except Exception as font_error:
                            print(f"خطأ في {font_name}: {font_error}")
                            continue
        except Exception as e:
            print(f"خطأ في الخط: {e}")
        
        print(f"الخط المستخدم: {arabic_font}")
        
        # إنشاء أنماط مخصصة للعربية مع تحسينات
        arabic_title = ParagraphStyle(
            'ArabicTitle',
            parent=styles['Title'],
            fontName=arabic_font,
            fontSize=20,
            alignment=1,  # توسيط
            spaceAfter=25,
            spaceBefore=10,
            textColor=colors.darkblue,
            leading=24,  # تباعد الأسطر
            wordWrap='RTL'  # اتجاه النص
        )
        
        arabic_heading = ParagraphStyle(
            'ArabicHeading',
            parent=styles['Heading2'],
            fontName=arabic_font,
            fontSize=16,
            alignment=1,  # توسيط
            spaceAfter=15,
            spaceBefore=10,
            textColor=colors.darkblue,
            leading=20,
            wordWrap='RTL'
        )
        
        arabic_normal = ParagraphStyle(
            'ArabicNormal',
            parent=styles['Normal'],
            fontName=arabic_font,
            fontSize=11,
            alignment=1,  # توسيط
            spaceAfter=8,
            leading=14,
            wordWrap='RTL'
        )
        
        # نمط خاص للجداول
        arabic_table = ParagraphStyle(
            'ArabicTable',
            parent=styles['Normal'],
            fontName=arabic_font,
            fontSize=10,
            alignment=1,
            leading=12,
            wordWrap='RTL'
        )
        
        # عنوان التقرير (مع معالجة النص العربي)
        if selected_title:
            title_text = process_arabic_text(f"تقرير إحصائيات نجوم المدرسة - {selected_title}")
        else:
            title_text = process_arabic_text("تقرير إحصائيات نجوم المدرسة")
        story.append(Paragraph(title_text, arabic_title))
        story.append(Spacer(1, 20))
        
        # الإحصائيات العامة
        general_title = process_arabic_text("الإحصائيات العامة")
        story.append(Paragraph(general_title, arabic_heading))
        story.append(Spacer(1, 12))
        
        # جدول الإحصائيات العامة (مع معالجة النصوص العربية)
        general_data = [
            [process_arabic_text('البيان'), process_arabic_text('العدد')],
            [process_arabic_text('إجمالي دورات التصويت'), str(general_stats.get('total_polls', 0))],
            [process_arabic_text('إجمالي الترشيحات'), str(general_stats.get('total_nominations', 0))],
            [process_arabic_text('الدورات النشطة'), str(general_stats.get('active_polls', 0))],
            [process_arabic_text('عدد الطلاب المرشحين'), str(general_stats.get('unique_students', 0))],
            [process_arabic_text('عدد المعلمين المرشحين'), str(general_stats.get('unique_teachers', 0))]
        ]
        
        general_table = Table(general_data, colWidths=[3*inch, 2*inch])
        general_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), arabic_font),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.lightgrey),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE')
        ]))
        
        story.append(general_table)
        story.append(PageBreak())
        
        # تفصيل النتائج حسب العنوان والمرحلة (مع معالجة النصوص العربية)
        for stats in stats_by_title_grade:
            if stats['nominations_count'] > 0:
                # عنوان القسم
                section_title = process_arabic_text(f"نتائج {stats['title']} - {stats['grade']}")
                story.append(Paragraph(section_title, arabic_heading))
                story.append(Spacer(1, 12))
                
                # ترتيب الطلاب
                if stats['ranked_students']:
                    students_data = [[
                        process_arabic_text('الترتيب'), 
                        process_arabic_text('اسم الطالب'), 
                        process_arabic_text('مجموع النقاط'), 
                        process_arabic_text('متوسط النقاط'), 
                        process_arabic_text('عدد الترشيحات')
                    ]]
                    
                    for i, student in enumerate(stats['ranked_students'], 1):
                        students_data.append([
                            str(i),
                            process_arabic_text(student['name']),  # معالجة اسم الطالب أيضاً
                            f"{student['total_score']:.1f}",
                            f"{student['average_score']:.1f}",
                            str(student['nominations_count'])
                        ])
                    
                    students_table = Table(students_data, colWidths=[0.8*inch, 3*inch, 1.2*inch, 1.2*inch, 1.2*inch])
                    students_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                        ('FONTNAME', (0, 0), (-1, -1), arabic_font),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('FONTSIZE', (0, 1), (-1, -1), 9),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.lightgrey),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE')
                    ]))
                    
                    story.append(students_table)
                    story.append(Spacer(1, 20))
        
        # إضافة تاريخ التقرير في النهاية
        story.append(Spacer(1, 30))
        date_text = process_arabic_text(f"تاريخ التقرير: {get_kuwait_time().strftime('%Y/%m/%d - %H:%M')}")
        story.append(Paragraph(date_text, arabic_normal))
        
        # إنشاء PDF
        doc.build(story)
        buffer.seek(0)
        
        # إرسال الملف
        from flask import send_file
        return send_file(
            buffer, 
            as_attachment=True, 
            download_name=f'star_survey_report_{get_kuwait_time().strftime("%Y%m%d_%H%M%S")}.pdf',
            mimetype='application/pdf'
        )
        
    except ImportError as ie:
        print(f"خطأ في الاستيراد: {str(ie)}")
        return jsonify({'success': False, 'message': f'خطأ في الاستيراد: {str(ie)}'})
    except Exception as e:
        print(f"خطأ في تصدير PDF: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء تصدير التقرير: {str(e)}'})

# ========== routes ترشيح نجوم المدرسة للمعلمين ==========

@app.route('/user/star-nomination')
def user_star_nomination():
    """صفحة ترشيح الطلاب لنجوم المدرسة"""
    if 'role' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم', 'مشرف']:
        return redirect(url_for('login'))
    
    # جلب إعدادات المدرسة
    school_settings = get_school_settings()
    
    # جلب المعلم الحالي
    teacher = User.query.filter_by(civil_id=session['civil_id']).first()
    teacher_subject = teacher.subject if teacher else None
    
    # جلب دورات التصويت النشطة
    # تحويل الوقت الحالي إلى naive datetime للمقارنة مع قاعدة البيانات
    current_time = get_kuwait_time().replace(tzinfo=None)
    active_polls_raw = StarPoll.query.filter_by(status='active').filter(
        StarPoll.start_date <= current_time,
        StarPoll.end_date >= current_time
    ).order_by(StarPoll.created_at.desc()).all()
    
    # تجميع الدورات النشطة بناءً على العنوان
    active_polls_grouped = {}
    for poll in active_polls_raw:
        if poll.title not in active_polls_grouped:
            active_polls_grouped[poll.title] = []
        active_polls_grouped[poll.title].append(poll)
    
    # جلب الشعب المتاحة لكل صف
    sections = db.session.query(Student.grade, Student.section).distinct().all()
    sections_data = [{'grade': s[0], 'section': s[1]} for s in sections]
    
    # جلب الصفوف الفريدة فقط
    unique_grades = db.session.query(Student.grade).distinct().order_by(Student.grade).all()
    unique_grades_data = [grade[0] for grade in unique_grades]
    
    return render_template('user_star_nomination.html',
                         school_settings=school_settings,
                         teacher_subject=teacher_subject,
                         active_polls_grouped=active_polls_grouped,
                         sections=sections_data,
                         unique_grades=unique_grades_data)

@app.route('/user/star-nomination/get-students', methods=['POST'])
def get_students_for_nomination():
    """جلب الطلاب بناءً على الصف والشعبة"""
    if 'role' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم', 'مشرف']:
        return jsonify({'error': 'غير مصرح'}), 403
    
    data = request.get_json()
    grade = data.get('grade')
    section = data.get('section')
    
    if not grade or not section:
        return jsonify({'error': 'بيانات غير مكتملة'}), 400
    
    # جلب الطلاب
    students = Student.query.filter_by(grade=grade, section=section).order_by(Student.name).all()
    
    students_data = []
    for student in students:
        students_data.append({
            'id': student.civil_id,
            'name': student.name,
            'civil_id': student.civil_id
        })
    
    return jsonify({'students': students_data})

@app.route('/user/star-nomination/get-class-sections', methods=['POST'])
def get_class_sections():
    """جلب الشعب بناءً على الصف المختار لأفضل فصل"""
    if 'role' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم', 'مشرف']:
        return jsonify({'error': 'غير مصرح'}), 403
    
    data = request.get_json()
    grade = data.get('grade')
    
    if not grade:
        return jsonify({'error': 'بيانات غير مكتملة'}), 400
    
    # جلب الشعب المتاحة للصف المختار
    sections = db.session.query(Student.section).filter_by(grade=grade).distinct().order_by(Student.section).all()
    
    sections_data = []
    for section in sections:
        sections_data.append({
            'section': section[0]
        })
    
    return jsonify({'sections': sections_data})

@app.route('/user/star-nomination/get-existing', methods=['POST'])
def get_existing_nomination():
    """جلب الترشيح الموجود للمعلم في دورة معينة"""
    if 'role' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم', 'مشرف']:
        return jsonify({'error': 'غير مصرح'}), 403
    
    data = request.get_json()
    poll_id = data.get('poll_id')
    grade = data.get('grade')
    
    if not poll_id or not grade:
        return jsonify({'error': 'بيانات غير مكتملة'}), 400
    
    # جلب المعلم الحالي
    teacher = User.query.filter_by(civil_id=session['civil_id']).first()
    if not teacher:
        return jsonify({'error': 'خطأ في بيانات المعلم'}), 400
    
    # البحث عن ترشيح موجود
    existing_nomination = StarNomination.query.filter_by(
        poll_id=poll_id,
        grade=grade,
        teacher_civil_id=teacher.civil_id
    ).first()
    
    if existing_nomination:
        nomination_data = {
            'teacher_notes': existing_nomination.teacher_notes or ''
        }
        
        if existing_nomination.grade == 'أفضل فصل':
            # بيانات أفضل فصل
            nomination_data.update({
                'class_grade': existing_nomination.class_grade,
                'class_section': existing_nomination.class_section,
                'discipline_commitment': existing_nomination.discipline_commitment,
                'cleanliness_care': existing_nomination.cleanliness_care,
                'activity_participation': existing_nomination.activity_participation,
                'cooperation_teamwork': existing_nomination.cooperation_teamwork,
                'academic_achievement': existing_nomination.academic_achievement
            })
        else:
            # بيانات الطالب العادي
            nomination_data.update({
                'section': existing_nomination.section,
                'student_id': existing_nomination.student_id,
                'student_name': existing_nomination.student_name,
                'academic_excellence': existing_nomination.academic_excellence,
                'behavior_discipline': existing_nomination.behavior_discipline,
                'activity_participation': existing_nomination.activity_participation,
                'peer_cooperation': existing_nomination.peer_cooperation,
                'attendance': existing_nomination.attendance
            })
        
        return jsonify({
            'exists': True,
            'nomination': nomination_data
        })
    else:
        return jsonify({'exists': False})

@app.route('/user/star-nomination/submit', methods=['POST'])
def submit_star_nomination():
    """إرسال ترشيح جديد"""
    if 'role' not in session or session['role'] not in ['عادي', 'مشرف محتوى', 'مشرف قسم', 'مشرف']:
        return jsonify({'success': False, 'message': 'غير مصرح'}), 403
    
    try:
        # استلام البيانات
        data = request.get_json() if request.is_json else request.form
        
        poll_id = data.get('poll_id')
        poll_title = data.get('poll_title')
        grade = data.get('grade')
        
        # التحقق من نوع الترشيح (أفضل فصل أم طالب عادي)
        is_best_class = grade == 'أفضل فصل'
        
        # تعريف المتغيرات افتراضياً
        class_grade = None
        class_section = None
        section = None
        student_id = None
        discipline_commitment = 0
        cleanliness_care = 0
        cooperation_teamwork = 0
        academic_achievement = 0
        academic_excellence = 0
        behavior_discipline = 0
        peer_cooperation = 0
        attendance = 0
        
        if is_best_class:
            # بيانات أفضل فصل
            class_grade = data.get('class_grade')
            class_section = data.get('class_section')
            
            # معايير التقييم لأفضل فصل
            discipline_commitment = int(data.get('discipline_commitment', 0))
            cleanliness_care = int(data.get('cleanliness_care', 0))
            activity_participation = int(data.get('activity_participation', 0))
            cooperation_teamwork = int(data.get('cooperation_teamwork', 0))
            academic_achievement = int(data.get('academic_achievement', 0))
            
            # التحقق من البيانات المطلوبة لأفضل فصل
            if not all([poll_id, grade, class_grade, class_section]):
                return jsonify({'success': False, 'message': 'جميع الحقول مطلوبة'})
        else:
            # بيانات الطالب العادي
            section = data.get('section')
            student_id = data.get('student_id')
            
            # معايير التقييم للطالب العادي
            academic_excellence = int(data.get('academic_excellence', 0))
            behavior_discipline = int(data.get('behavior_discipline', 0))
            activity_participation = int(data.get('activity_participation', 0))
            peer_cooperation = int(data.get('peer_cooperation', 0))
            attendance = int(data.get('attendance', 0))
            
            # التحقق من البيانات المطلوبة للطالب العادي
            if not all([poll_id, grade, section, student_id]):
                return jsonify({'success': False, 'message': 'جميع الحقول مطلوبة'})
        
        teacher_notes = data.get('teacher_notes', '').strip()
        
        # التحقق من صحة التقييمات
        if is_best_class:
            if not all(1 <= score <= 5 for score in [discipline_commitment, cleanliness_care, 
                       activity_participation, cooperation_teamwork, academic_achievement]):
                return jsonify({'success': False, 'message': 'يجب أن تكون جميع التقييمات بين 1 و 5 نجوم'})
        else:
            if not all(1 <= score <= 5 for score in [academic_excellence, behavior_discipline, 
                       activity_participation, peer_cooperation, attendance]):
                return jsonify({'success': False, 'message': 'يجب أن تكون جميع التقييمات بين 1 و 5 نجوم'})
        
        # التحقق من وجود الدورة وأنها نشطة
        poll = StarPoll.query.get(poll_id)
        if not poll:
            return jsonify({'success': False, 'message': 'دورة التصويت غير موجودة'})
        
        if poll.get_status() != 'نشطة':
            return jsonify({'success': False, 'message': 'دورة التصويت غير نشطة حالياً'})
        
        # جلب بيانات الطالب (للترشيح العادي فقط)
        if not is_best_class:
            student = Student.query.get(student_id)
            if not student:
                return jsonify({'success': False, 'message': 'بيانات الطالب غير موجودة'})
        
        # جلب بيانات المعلم
        teacher = User.query.filter_by(civil_id=session['civil_id']).first()
        if not teacher:
            return jsonify({'success': False, 'message': 'خطأ في بيانات المعلم'})
        
        # التحقق من عدم وجود ترشيح سابق لنفس المعلم في نفس الدورة والصف
        existing_nomination = StarNomination.query.filter_by(
            poll_id=poll_id,
            grade=grade,
            teacher_civil_id=teacher.civil_id
        ).first()
        
        is_update = bool(existing_nomination)
        
        if existing_nomination:
            # تحديث الترشيح الموجود
            if is_best_class:
                # تحديث بيانات أفضل فصل
                existing_nomination.class_grade = class_grade
                existing_nomination.class_section = class_section
                existing_nomination.section = class_section  # حفظ الشعبة في الحقل الموجود
                existing_nomination.student_id = f"{class_grade}_{class_section}"  # معرف فريد للفصل
                existing_nomination.student_name = f"فصل {class_grade} - {class_section}"
                existing_nomination.student_civil_id = f"{class_grade}_{class_section}"
                existing_nomination.discipline_commitment = discipline_commitment
                existing_nomination.cleanliness_care = cleanliness_care
                existing_nomination.activity_participation = activity_participation
                existing_nomination.cooperation_teamwork = cooperation_teamwork
                existing_nomination.academic_achievement = academic_achievement
            else:
                # تحديث بيانات الطالب العادي
                existing_nomination.section = section
                existing_nomination.student_id = student.civil_id
                existing_nomination.student_name = student.name
                existing_nomination.student_civil_id = student.civil_id
                existing_nomination.academic_excellence = academic_excellence
                existing_nomination.behavior_discipline = behavior_discipline
                existing_nomination.activity_participation = activity_participation
                existing_nomination.peer_cooperation = peer_cooperation
                existing_nomination.attendance = attendance
            
            existing_nomination.teacher_notes = teacher_notes
            existing_nomination.updated_at = get_kuwait_time().replace(tzinfo=None)
            
            db.session.commit()
            
            # تسجيل العملية في سجل الأنشطة
            student_name = existing_nomination.student_name
            log_activity(
                operation_type='تعديل',
                table_name='star_nominations',
                record_id=str(existing_nomination.id),
                new_data={
                    'student_name': student_name,
                    'total_score': existing_nomination.get_total_score()
                },
                description=f'تم تعديل ترشيح {student_name} في دورة {poll_title}'
            )
            
            message = f'تم تحديث ترشيح {student_name} بنجاح!'
        else:
            # إنشاء ترشيح جديد
            if is_best_class:
                # إنشاء ترشيح لأفضل فصل
                new_nomination = StarNomination(
                    poll_id=poll_id,
                    poll_title=poll_title,
                    grade=grade,
                    section=class_section,
                    student_id=f"{class_grade}_{class_section}",
                    student_name=f"فصل {class_grade} - {class_section}",
                    student_civil_id=f"{class_grade}_{class_section}",
                    teacher_civil_id=teacher.civil_id,
                    teacher_name=teacher.name,
                    teacher_subject=teacher.subject,
                    discipline_commitment=discipline_commitment,
                    cleanliness_care=cleanliness_care,
                    activity_participation=activity_participation,
                    cooperation_teamwork=cooperation_teamwork,
                    academic_achievement=academic_achievement,
                    class_grade=class_grade,
                    class_section=class_section,
                    teacher_notes=teacher_notes
                )
                
                db.session.add(new_nomination)
                db.session.commit()
                
                # تسجيل العملية في سجل الأنشطة
                log_activity(
                    operation_type='إضافة',
                    table_name='star_nominations',
                    record_id=str(new_nomination.id),
                    new_data={
                        'student_name': f"فصل {class_grade} - {class_section}",
                        'teacher_name': teacher.name,
                        'total_score': new_nomination.get_total_score()
                    },
                    description=f'تم ترشيح فصل {class_grade} - {class_section} في دورة {poll_title}'
                )
                
                message = f'تم ترشيح فصل {class_grade} - {class_section} بنجاح!'
            else:
                # إنشاء ترشيح للطالب العادي
                new_nomination = StarNomination(
                    poll_id=poll_id,
                    poll_title=poll_title,
                    grade=grade,
                    section=section,
                    student_id=student.civil_id,
                    student_name=student.name,
                    student_civil_id=student.civil_id,
                    teacher_civil_id=teacher.civil_id,
                    teacher_name=teacher.name,
                    teacher_subject=teacher.subject,
                    academic_excellence=academic_excellence,
                    behavior_discipline=behavior_discipline,
                    activity_participation=activity_participation,
                    peer_cooperation=peer_cooperation,
                    attendance=attendance,
                    teacher_notes=teacher_notes
                )
                
                db.session.add(new_nomination)
                db.session.commit()
                
                # تسجيل العملية في سجل الأنشطة
                log_activity(
                    operation_type='إضافة',
                    table_name='star_nominations',
                    record_id=str(new_nomination.id),
                    new_data={
                        'student_name': student.name,
                        'teacher_name': teacher.name,
                        'total_score': new_nomination.get_total_score()
                    },
                    description=f'تم ترشيح الطالب {student.name} في دورة {poll_title}'
                )
                
                message = f'تم ترشيح الطالب {student.name} بنجاح!'
        
        return jsonify({
            'success': True, 
            'message': message,
            'is_update': is_update,
            'student_name': new_nomination.student_name if not is_update else existing_nomination.student_name
        })
        
    except Exception as e:
        db.session.rollback()
        import traceback
        print(f"خطأ في إرسال الترشيح: {str(e)}")
        print(f"تفاصيل الخطأ: {traceback.format_exc()}")
        return jsonify({'success': False, 'message': 'حدث خطأ أثناء إرسال الترشيح. حاول مرة أخرى'})

# ======================== ملاحظات مهمة حول التوقيت ========================
# تم تحديث جميع استخدامات datetime.now() في النظام لاستخدام get_kuwait_time()
# لضمان استخدام التوقيت المحلي للكويت (UTC+3) بدلاً من توقيت السيرفر
# 
# الأماكن التي تم تحديثها:
# - دوال التحقق من حالة الانتخابات والتصويت
# - أسماء الملفات المرفوعة (مع التوقيت)
# - التواريخ المعروضة في التقارير
# - حسابات الوقت المتبقي
# - عرض السنة الحالية في القوالب
# 
# الأماكن التي لم يتم تحديثها (لأنها تحتاج توقيت UTC):
# - datetime.utcnow() لحفظ التواريخ في قاعدة البيانات
# - حسابات التواريخ النسبية (مثل cutoff dates)

# ======================== Attendance Routes ========================

@app.route('/admin/attendance')
@login_required
def admin_attendance():
    """صفحة تسجيل الغياب والحضور"""
    # جلب بيانات المعلم الحالي
    teacher_name = session.get('name', 'غير محدد')
    teacher_subject = session.get('subject', 'بدون مادة محددة')
    
    # جلب إعدادات المدرسة
    school_settings = SchoolSettings.query.first()
    
    # تمرير حالة المشرف إلى القالب
    user_is_admin = session.get('role') == 'مشرف'
    
    return render_template('admin_attendance.html', 
                         teacher_name=teacher_name, 
                         teacher_subject=teacher_subject,
                         school_settings=school_settings,
                         user_is_admin=user_is_admin)

@app.route('/api/grades')
@login_required
def api_grades():
    """API للحصول على قائمة الصفوف"""
    try:
        grades = db.session.query(Student.grade).distinct().all()
        grades_list = [grade[0] for grade in grades if grade[0]]
        return jsonify(grades_list)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/sections')
@login_required
def api_sections():
    """API للحصول على قائمة الفصول حسب الصف"""
    try:
        grade = request.args.get('grade')
        if not grade:
            return jsonify([])
        
        sections = db.session.query(Student.section).filter(
            Student.grade == grade
        ).distinct().all()
        sections_list = sorted([section[0] for section in sections if section[0]])
        return jsonify(sections_list)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def get_student_special_case(civil_id):
    """الحصول على الحالة الخاصة للطالب"""
    try:
        special_case = SpecialCase.query.filter_by(student_id=civil_id).order_by(SpecialCase.created_at.desc()).first()
        if special_case:
            return {
                'has_special_case': True,
                'status': special_case.status,
                'action': special_case.action,
                'created_at': special_case.created_at.strftime('%Y-%m-%d %H:%M')
            }
        return {'has_special_case': False}
    except Exception as e:
        return {'has_special_case': False}

@app.route('/api/attendance/retrieve', methods=['POST'])
@login_required
def api_attendance_retrieve():
    """API لاسترجاع بيانات الحضور والغياب"""
    try:
        data = request.get_json()
        date_str = data.get('date')
        period = data.get('period')
        grade = data.get('grade')
        section = data.get('section')
        
        if not all([date_str, period, grade, section]):
            return jsonify({'success': False, 'message': 'جميع الحقول مطلوبة'})
        
        # تحويل التاريخ
        attendance_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        
        # تحديث حالة الفصول بناءً على التاريخ الحالي
        update_class_statuses(attendance_date)
        
        # البحث عن سجل موجود
        existing_record = Attendance.query.filter_by(
            date=attendance_date,
            period=period,
            grade=grade,
            section=section
        ).first()
        
        # جلب بيانات الطلاب
        students = Student.query.filter_by(
            grade=grade,
            section=section
        ).all()
        
        students_data = []
        attendance_data = {}
        is_read_only = False
        
        if existing_record:
            # إذا كان هناك سجل موجود
            try:
                attendance_data = json.loads(existing_record.attendance_data)
                is_read_only = existing_record.teacher_id != session.get('civil_id')
                # السماح للمشرف بالتحرير دائمًا
                if session.get('role') == 'مشرف':
                    is_read_only = False
            except:
                attendance_data = {}
            
            # تحضير بيانات الطلاب مع حالة الحضور وحالة الفصل والاستدعاء
            for student in students:
                # فحص حالة الفصل للطالب
                class_status = get_student_class_status(student.civil_id, attendance_date)
                # فحص حالة الاستدعاء للطالب
                summons_status = get_student_summons_status(student.civil_id)
                # فحص الحالة الخاصة للطالب
                special_case = get_student_special_case(student.civil_id)
                
                students_data.append({
                    'civil_id': student.civil_id,
                    'name': student.name,
                    'grade': student.grade,
                    'section': student.section,
                    'class_status': class_status,
                    'summons_status': summons_status,
                    'special_case': special_case
                })
            
            return jsonify({
                'success': True,
                'message': f'تم استرجاع سجل موجود - مسجل بواسطة: {existing_record.teacher_name}',
                'students': students_data,
                'attendance_data': attendance_data,
                'is_read_only': is_read_only,
                'attendance_record': {
                    'id': existing_record.id,
                    'teacher_name': existing_record.teacher_name,
                    'teacher_id': existing_record.teacher_id,
                    'created_at': existing_record.created_at.isoformat(),
                    'updated_at': existing_record.updated_at.isoformat()
                }
            })
        else:
            # إذا لم يكن هناك سجل موجود، إرجاع الطلاب فقط
            for student in students:
                # فحص حالة الفصل للطالب
                class_status = get_student_class_status(student.civil_id, attendance_date)
                # فحص حالة الاستدعاء للطالب
                summons_status = get_student_summons_status(student.civil_id)
                # فحص الحالة الخاصة للطالب
                special_case = get_student_special_case(student.civil_id)
                
                students_data.append({
                    'civil_id': student.civil_id,
                    'name': student.name,
                    'grade': student.grade,
                    'section': student.section,
                    'class_status': class_status,
                    'summons_status': summons_status,
                    'special_case': special_case
                })
            
            return jsonify({
                'success': True,
                'message': 'لا يوجد سجل سابق، يمكنك تسجيل جديد',
                'students': students_data,
                'attendance_data': {},
                'is_read_only': False,
                'attendance_record': None
            })
            
    except Exception as e:
        return jsonify({'success': False, 'message': f'خطأ في استرجاع البيانات: {str(e)}'})

@app.route('/api/attendance/save', methods=['POST'])
@login_required
def api_attendance_save():
    """API لحفظ بيانات الحضور والغياب"""
    try:
        data = request.get_json()
        date_str = data.get('date')
        period = data.get('period')
        grade = data.get('grade')
        section = data.get('section')
        attendance_data = data.get('attendance_data', {})
        is_update = data.get('is_update', False)
        
        if not all([date_str, period, grade, section]):
            return jsonify({'success': False, 'message': 'جميع الحقول مطلوبة'})
        
        # تحويل التاريخ
        attendance_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        
        # التحقق من وجود سجل موجود
        existing_record = Attendance.query.filter_by(
            date=attendance_date,
            period=period,
            grade=grade,
            section=section
        ).first()
        
        teacher_name = session.get('name', 'غير محدد')
        teacher_id = session.get('civil_id', 'غير محدد')
        
        if existing_record:
            # تحديث سجل موجود
            # السماح للمشرف بتعديل سجلات المعلمين الآخرين
            if existing_record.teacher_id != teacher_id and session.get('role') != 'مشرف':
                return jsonify({
                    'success': False, 
                    'message': 'لا يمكنك تعديل سجل مسجل بواسطة معلم آخر'
                })
            
            existing_record.attendance_data = json.dumps(attendance_data)
            existing_record.updated_at = get_kuwait_time()
            db.session.commit()
            
            return jsonify({
                'success': True,
                'message': 'تم تحديث سجل الحضور بنجاح',
                'attendance_record': {
                    'id': existing_record.id,
                    'teacher_name': existing_record.teacher_name,
                    'teacher_id': existing_record.teacher_id,
                    'created_at': existing_record.created_at.isoformat(),
                    'updated_at': existing_record.updated_at.isoformat()
                }
            })
        else:
            # إنشاء سجل جديد
            new_record = Attendance(
                date=attendance_date,
                period=period,
                grade=grade,
                section=section,
                teacher_name=teacher_name,
                teacher_id=teacher_id,
                attendance_data=json.dumps(attendance_data)
            )
            
            db.session.add(new_record)
            db.session.commit()
            
            return jsonify({
                'success': True,
                'message': 'تم تسجيل الحضور بنجاح',
                'attendance_record': {
                    'id': new_record.id,
                    'teacher_name': new_record.teacher_name,
                    'teacher_id': new_record.teacher_id,
                    'created_at': new_record.created_at.isoformat(),
                    'updated_at': new_record.updated_at.isoformat()
                }
            })
            
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'خطأ في حفظ البيانات: {str(e)}'})

@app.route('/school-absence')
@login_required
def school_absence_page():
    """صفحة غياب المدرسة (عرض عام للتقارير حسب التاريخ/الصف/الشعبة)"""
    school_settings = get_school_settings()
    teacher_name = session.get('name')
    teacher_subject = session.get('subject')
    return render_template('admin_school_absence.html', school_settings=school_settings, teacher_name=teacher_name, teacher_subject=teacher_subject)

@app.route('/admin/violations', methods=['GET', 'POST'])
@login_required
def admin_violations():
    """صفحة إدارة المخالفات العامة - للمشرف فقط"""
    # التحقق من الصلاحية
    if session.get('role') != 'مشرف':
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    school_settings = get_school_settings()
    
    if request.method == 'POST':
        violation_text = request.form.get('violation_text', '').strip()
        if violation_text:
            try:
                violation = Violation(
                    violation_text=violation_text,
                    created_by=session['civil_id']
                )
                db.session.add(violation)
                db.session.commit()
                
                # تسجيل العملية في سجل العمليات
                log_activity(
                    operation_type='إضافة',
                    table_name='violation',
                    record_id=str(violation.id),
                    new_data={'violation_text': violation_text},
                    description=f'تم إضافة مخالفة عامة: {violation_text[:50]}...'
                )
                
                flash('تم إضافة المخالفة بنجاح', 'success')
            except Exception as e:
                db.session.rollback()
                flash(f'حدث خطأ أثناء إضافة المخالفة: {str(e)}', 'error')
        else:
            flash('يرجى إدخال نص المخالفة', 'error')
    
    # جلب جميع المخالفات
    violations = Violation.query.order_by(Violation.created_at.desc()).all()
    
    return render_template('admin_violations.html', 
                         violations=violations, 
                         school_settings=school_settings)

@app.route('/admin/violations/edit/<int:violation_id>', methods=['GET', 'POST'])
@login_required
def edit_violation(violation_id):
    """تعديل مخالفة - للمشرف فقط"""
    if session.get('role') != 'مشرف':
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    violation = Violation.query.get_or_404(violation_id)
    
    if request.method == 'POST':
        violation_text = request.form.get('violation_text', '').strip()
        if violation_text:
            try:
                old_text = violation.violation_text
                violation.violation_text = violation_text
                violation.updated_at = get_kuwait_time()
                db.session.commit()
                
                # تسجيل العملية في سجل العمليات
                log_activity(
                    operation_type='تعديل',
                    table_name='violation',
                    record_id=str(violation.id),
                    old_data={'violation_text': old_text},
                    new_data={'violation_text': violation_text},
                    description=f'تم تعديل مخالفة عامة من: {old_text[:30]}... إلى: {violation_text[:30]}...'
                )
                
                flash('تم تعديل المخالفة بنجاح', 'success')
                return redirect(url_for('admin_violations'))
            except Exception as e:
                db.session.rollback()
                flash(f'حدث خطأ أثناء تعديل المخالفة: {str(e)}', 'error')
        else:
            flash('يرجى إدخال نص المخالفة', 'error')
    
    return render_template('edit_violation.html', violation=violation)

@app.route('/admin/violations/delete/<int:violation_id>', methods=['POST'])
@login_required
def delete_violation(violation_id):
    """حذف مخالفة - للمشرف فقط"""
    if session.get('role') != 'مشرف':
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    violation = Violation.query.get_or_404(violation_id)
    
    try:
        violation_text = violation.violation_text
        db.session.delete(violation)
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='حذف',
            table_name='violation',
            record_id=str(violation.id),
            old_data={'violation_text': violation_text},
            description=f'تم حذف مخالفة عامة: {violation_text[:50]}...'
        )
        
        flash('تم حذف المخالفة بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء حذف المخالفة: {str(e)}', 'error')
    
    return redirect(url_for('admin_violations'))

@app.route('/admin/create_violations_table')
@login_required
def create_violations_table():
    """إنشاء جدول المخالفات في قاعدة البيانات"""
    if session.get('role') != 'مشرف':
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    try:
        # إنشاء الجدول
        db.create_all()
        
        # التحقق من وجود الجدول
        inspector = inspect(db.engine)
        tables = inspector.get_table_names()
        
        if 'violation' in tables:
            flash('تم إنشاء جدول المخالفات بنجاح', 'success')
        else:
            flash('حدث خطأ في إنشاء جدول المخالفات', 'error')
            
    except Exception as e:
        flash(f'حدث خطأ أثناء إنشاء الجدول: {str(e)}', 'error')
    
    return redirect(url_for('admin_violations'))

@app.route('/admin/summons', methods=['GET', 'POST'])
@login_required
def admin_summons():
    """صفحة إدارة استدعاءات أولياء الأمور - للمشرف ومشرف الجناح فقط"""
    # التحقق من الصلاحية
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    # الحصول على إعدادات المدرسة
    school_settings = SchoolSettings.query.first()
    
    if request.method == 'POST':
        try:
            # قراءة البيانات
            student_civil_id = request.form['student_civil_id']
            student_name = request.form['student_name']
            grade = request.form['grade']
            section = request.form['section']
            summons_date = datetime.strptime(request.form['summons_date'], '%Y-%m-%d').date()
            reason = request.form['reason']
            subject = request.form['subject']
            teacher_civil_id = request.form['teacher_civil_id']
            teacher_name = request.form['teacher_name']
            
            # منع تكرار استدعاء لنفس الطالب في نفس التاريخ
            existing = Summons.query.filter(
                Summons.student_civil_id == student_civil_id,
                Summons.summons_date == summons_date
            ).first()
            if existing:
                flash('لا يمكن تسجيل استدعاء لنفس الطالب في نفس التاريخ', 'error')
                return redirect(url_for('admin_summons'))
            
            # إنشاء استدعاء جديد
            summons = Summons(
                student_civil_id=student_civil_id,
                student_name=student_name,
                grade=grade,
                section=section,
                summons_date=summons_date,
                reason=reason,
                subject=subject,
                teacher_civil_id=teacher_civil_id,
                teacher_name=teacher_name,
                created_by_civil_id=session['civil_id'],
                created_by_name=session['name'],
                status='pending'
            )
            
            db.session.add(summons)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity('إضافة', 'summons', str(summons.id), f'تم إضافة استدعاء لولي أمر الطالب {summons.student_name}')
            
            flash('تم إضافة الاستدعاء بنجاح', 'success')
            return redirect(url_for('admin_summons'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء إضافة الاستدعاء: {str(e)}', 'error')
    
    # الحصول على جميع الاستدعاءات
    summons_list = Summons.query.order_by(Summons.created_at.desc()).all()
    
    # الحصول على البيانات للقوائم المنسدلة
    students = Student.query.all()
    users = User.query.filter(User.role != 'مشرف').all()
    
    # تجميع البيانات للقوائم المنسدلة
    grades = sorted(list(set([student.grade for student in students])))
    sections = sorted(list(set([student.section for student in students])))
    subjects = sorted(list(set([user.subject for user in users if user.subject and user.subject != '-'])))
    
    return render_template('admin_summons.html', 
                         summons_list=summons_list,
                         students=students,
                         users=users,
                         grades=grades,
                         sections=sections,
                         subjects=subjects,
                         school_settings=school_settings)

@app.route('/admin/summons/edit/<int:summons_id>', methods=['GET', 'POST'])
@login_required
def edit_summons(summons_id):
    """تعديل استدعاء - للمشرف ومشرف الجناح فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    summons = Summons.query.get_or_404(summons_id)
    
    # التحقق من الصلاحية للتعديل (المشرف أو الأخصائي أو منشئ الاستدعاء)
    if (session.get('role') not in ['مشرف', 'أخصائي']) and summons.created_by_civil_id != session.get('civil_id'):
        flash('ليس لديك صلاحية لتعديل هذا الاستدعاء', 'error')
        return redirect(url_for('admin_summons'))
    
    # الحصول على إعدادات المدرسة
    school_settings = SchoolSettings.query.first()
    
    if request.method == 'POST':
        try:
            summons.student_civil_id = request.form['student_civil_id']
            summons.student_name = request.form['student_name']
            summons.grade = request.form['grade']
            summons.section = request.form['section']
            summons.summons_date = datetime.strptime(request.form['summons_date'], '%Y-%m-%d').date()
            summons.reason = request.form['reason']
            summons.subject = request.form['subject']
            summons.teacher_civil_id = request.form['teacher_civil_id']
            summons.teacher_name = request.form['teacher_name']
            summons.status = request.form['status']
            summons.additional_notes = request.form.get('additional_notes', '')
            
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity('تعديل', 'summons', str(summons.id), f'تم تعديل استدعاء ولي أمر الطالب {summons.student_name}')
            
            flash('تم تعديل الاستدعاء بنجاح', 'success')
            return redirect(url_for('admin_summons'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء تعديل الاستدعاء: {str(e)}', 'error')
    
    # الحصول على البيانات للقوائم المنسدلة
    students = Student.query.all()
    users = User.query.filter(User.role != 'مشرف').all()
    
    # تجميع البيانات للقوائم المنسدلة
    grades = sorted(list(set([student.grade for student in students])))
    sections = sorted(list(set([student.section for student in students])))
    subjects = sorted(list(set([user.subject for user in users if user.subject and user.subject != '-'])))
    
    return render_template('edit_summons.html', 
                         summons=summons,
                         students=students,
                         users=users,
                         grades=grades,
                         sections=sections,
                         subjects=subjects,
                         school_settings=school_settings)

@app.route('/admin/summons/delete/<int:summons_id>', methods=['POST'])
@login_required
def delete_summons(summons_id):
    """حذف استدعاء - للمشرف ومشرف الجناح فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    summons = Summons.query.get_or_404(summons_id)
    
    # التحقق من الصلاحية للحذف (المشرف أو منشئ الاستدعاء)
    if session.get('role') != 'مشرف' and summons.created_by_civil_id != session.get('civil_id'):
        flash('ليس لديك صلاحية لحذف هذا الاستدعاء', 'error')
        return redirect(url_for('admin_summons'))
    
    try:
        student_name = summons.student_name
        db.session.delete(summons)
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity('حذف', 'summons', str(summons_id), f'تم حذف استدعاء ولي أمر الطالب {student_name}')
        
        flash('تم حذف الاستدعاء بنجاح', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء حذف الاستدعاء: {str(e)}', 'error')
    
    return redirect(url_for('admin_summons'))

@app.route('/admin/positive-behavior', methods=['GET', 'POST'])
@login_required
def admin_positive_behavior():
    """إدارة السلوك الإيجابي - متاحة لجميع الصلاحيات"""
    school_settings = get_school_settings()

    grades = [g[0] for g in db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()]
    sections = [s[0] for s in db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()]
    student_names = [n[0] for n in db.session.query(Student.name).distinct().order_by(Student.name.asc()).all()]
    periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']

    if request.method == 'POST':
        try:
            grade = request.form.get('grade')
            section = request.form.get('section')
            period = request.form.get('period')
            student_civil_id = request.form.get('student_civil_id')
            positivity_type = request.form.get('positivity_type')
            details = request.form.get('details', '')

            student = Student.query.get(student_civil_id)
            if not student:
                flash('الطالب غير موجود', 'error')
                return redirect(url_for('admin_positive_behavior'))

            teacher = User.query.filter_by(civil_id=session.get('civil_id')).first()
            teacher_subject = teacher.subject if teacher and teacher.subject and teacher.subject != '-' else None

            record = PositiveBehavior(
                student_civil_id=student.civil_id,
                student_name=student.name,
                grade=grade or student.grade,
                section=section or student.section,
                period=period,
                positivity_type=positivity_type,
                details=details,
                teacher_civil_id=session.get('civil_id'),
                teacher_name=session.get('name'),
                teacher_subject=teacher_subject,
                created_by=session.get('civil_id')
            )
            db.session.add(record)
            db.session.commit()

            log_activity('إضافة', 'positive_behavior', str(record.id), f"تسجيل سلوك إيجابي للطالب {record.student_name}")
            flash('تم حفظ السلوك الإيجابي بنجاح', 'success')
            return redirect(url_for('admin_positive_behavior', period=period))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء الحفظ: {str(e)}', 'error')

    selected_period = request.args.get('period')
    teacher_civil = session.get('civil_id')
    cards = []
    if selected_period:
        cards = PositiveBehavior.query \
            .filter_by(period=selected_period, created_by=teacher_civil) \
            .order_by(PositiveBehavior.created_at.desc()) \
            .all()

    return render_template('admin_positive_behavior.html',
                           grades=grades,
                           sections=sections,
                           student_names=student_names,
                           periods=periods,
                           selected_period=selected_period,
                           cards=cards,
                           school_settings=school_settings,
                           session=session)

@app.route('/admin/positive-behavior/edit/<int:record_id>', methods=['GET', 'POST'])
@login_required
def edit_positive_behavior(record_id):
    record = PositiveBehavior.query.get_or_404(record_id)
    if record.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لتعديل هذا السجل', 'error')
        return redirect(url_for('admin_positive_behavior', period=record.period))

    school_settings = get_school_settings()
    periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']

    if request.method == 'POST':
        try:
            record.grade = request.form.get('grade') or record.grade
            record.section = request.form.get('section') or record.section
            record.period = request.form.get('period') or record.period
            record.positivity_type = request.form.get('positivity_type') or record.positivity_type
            record.details = request.form.get('details', '')
            new_student_civil_id = request.form.get('student_civil_id') or record.student_civil_id
            if new_student_civil_id != record.student_civil_id:
                student = Student.query.get(new_student_civil_id)
                if not student:
                    flash('الطالب غير موجود', 'error')
                    return redirect(url_for('edit_positive_behavior', record_id=record.id))
                record.student_civil_id = student.civil_id
                record.student_name = student.name
            db.session.commit()
            log_activity('تعديل', 'positive_behavior', str(record.id), f"تعديل سلوك إيجابي للطالب {record.student_name}")
            flash('تم تعديل السجل بنجاح', 'success')
            return redirect(url_for('admin_positive_behavior', period=record.period))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء التعديل: {str(e)}', 'error')

    grades = [g[0] for g in db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()]
    sections = [s[0] for s in db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()]

    return render_template('edit_positive_behavior.html',
                           record=record,
                           grades=grades,
                           sections=sections,
                           periods=periods,
                           school_settings=school_settings,
                           session=session)

@app.route('/admin/positive-behavior/delete/<int:record_id>', methods=['POST'])
@login_required
def delete_positive_behavior(record_id):
    record = PositiveBehavior.query.get_or_404(record_id)
    if record.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لحذف هذا السجل', 'error')
        return redirect(url_for('admin_positive_behavior', period=record.period))
    try:
        student_name = record.student_name
        period = record.period
        db.session.delete(record)
        db.session.commit()
        log_activity('حذف', 'positive_behavior', str(record_id), f"حذف سلوك إيجابي للطالب {student_name}")
        flash('تم حذف السجل بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء الحذف: {str(e)}', 'error')
    return redirect(url_for('admin_positive_behavior', period=period))

@app.route('/admin/negative-behavior', methods=['GET', 'POST'])
@login_required
def admin_negative_behavior():
    """إدارة السلوك السلبي - متاحة لجميع الصلاحيات"""
    school_settings = get_school_settings()

    grades = [g[0] for g in db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()]
    sections = [s[0] for s in db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()]
    periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']

    if request.method == 'POST':
        try:
            grade = request.form.get('grade')
            section = request.form.get('section')
            period = request.form.get('period')
            student_civil_id = request.form.get('student_civil_id')
            negativity_type = request.form.get('negativity_type')
            details = request.form.get('details', '')

            student = Student.query.get(student_civil_id)
            if not student:
                flash('الطالب غير موجود', 'error')
                return redirect(url_for('admin_negative_behavior'))

            teacher = User.query.filter_by(civil_id=session.get('civil_id')).first()
            teacher_subject = teacher.subject if teacher and teacher.subject and teacher.subject != '-' else None

            record = NegativeBehavior(
                student_civil_id=student.civil_id,
                student_name=student.name,
                grade=grade or student.grade,
                section=section or student.section,
                period=period,
                negativity_type=negativity_type,
                details=details,
                teacher_civil_id=session.get('civil_id'),
                teacher_name=session.get('name'),
                teacher_subject=teacher_subject,
                created_by=session.get('civil_id')
            )
            db.session.add(record)
            db.session.commit()

            log_activity('إضافة', 'negative_behavior', str(record.id), f"تسجيل سلوك سلبي للطالب {record.student_name}")
            flash('تم حفظ السلوك السلبي بنجاح', 'success')
            return redirect(url_for('admin_negative_behavior', period=period))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء الحفظ: {str(e)}', 'error')

    selected_period = request.args.get('period')
    teacher_civil = session.get('civil_id')
    cards = []
    if selected_period:
        cards = NegativeBehavior.query \
            .filter_by(period=selected_period, created_by=teacher_civil) \
            .order_by(NegativeBehavior.created_at.desc()) \
            .all()

    return render_template('admin_negative_behavior.html',
                           grades=grades,
                           sections=sections,
                           periods=periods,
                           selected_period=selected_period,
                           cards=cards,
                           school_settings=school_settings,
                           session=session)

@app.route('/admin/negative-behavior/edit/<int:record_id>', methods=['GET', 'POST'])
@login_required
def edit_negative_behavior(record_id):
    record = NegativeBehavior.query.get_or_404(record_id)
    if record.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لتعديل هذا السجل', 'error')
        return redirect(url_for('admin_negative_behavior', period=record.period))

    school_settings = get_school_settings()
    periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']

    if request.method == 'POST':
        try:
            record.grade = request.form.get('grade') or record.grade
            record.section = request.form.get('section') or record.section
            record.period = request.form.get('period') or record.period
            record.negativity_type = request.form.get('negativity_type') or record.negativity_type
            record.details = request.form.get('details', '')
            new_student_civil_id = request.form.get('student_civil_id') or record.student_civil_id
            if new_student_civil_id != record.student_civil_id:
                student = Student.query.get(new_student_civil_id)
                if not student:
                    flash('الطالب غير موجود', 'error')
                    return redirect(url_for('edit_negative_behavior', record_id=record.id))
                record.student_civil_id = student.civil_id
                record.student_name = student.name
            db.session.commit()
            log_activity('تعديل', 'negative_behavior', str(record.id), f"تعديل سلوك سلبي للطالب {record.student_name}")
            flash('تم تعديل السجل بنجاح', 'success')
            return redirect(url_for('admin_negative_behavior', period=record.period))
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء التعديل: {str(e)}', 'error')

    grades = [g[0] for g in db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()]
    sections = [s[0] for s in db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()]

    return render_template('edit_negative_behavior.html',
                           record=record,
                           grades=grades,
                           sections=sections,
                           periods=periods,
                           school_settings=school_settings,
                           session=session)

@app.route('/admin/negative-behavior/delete/<int:record_id>', methods=['POST'])
@login_required
def delete_negative_behavior(record_id):
    record = NegativeBehavior.query.get_or_404(record_id)
    if record.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لحذف هذا السجل', 'error')
        return redirect(url_for('admin_negative_behavior', period=record.period))
    try:
        student_name = record.student_name
        period = record.period
        db.session.delete(record)
        db.session.commit()
        log_activity('حذف', 'negative_behavior', str(record_id), f"حذف سلوك سلبي للطالب {student_name}")
        flash('تم حذف السجل بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء الحذف: {str(e)}', 'error')
    return redirect(url_for('admin_negative_behavior', period=period))

@app.route('/admin/summons/get_students_by_grade_section')
@login_required
def get_students_by_grade_section():
    """الحصول على الطلاب حسب الصف والشعبة"""
    grade = request.args.get('grade')
    section = request.args.get('section')
    
    if not grade or not section:
        return jsonify([])
    
    students = Student.query.filter_by(grade=grade, section=section).all()
    return jsonify([{
        'civil_id': student.civil_id,
        'name': student.name
    } for student in students])

@app.route('/admin/summons/get_teachers_by_subject')
@login_required
def get_teachers_by_subject():
    """الحصول على المعلمين حسب المادة"""
    subject = request.args.get('subject')
    
    if not subject:
        return jsonify([])
    
    teachers = User.query.filter_by(subject=subject).filter(User.role != 'مشرف').all()
    return jsonify([{
        'civil_id': teacher.civil_id,
        'name': teacher.name
    } for teacher in teachers])

@app.route('/admin/summons/get_sections_by_grade')
@login_required
def get_sections_by_grade():
    """الحصول على الشعب حسب الصف"""
    grade = request.args.get('grade')
    
    if not grade:
        return jsonify([])
    
    students = Student.query.filter_by(grade=grade).all()
    sections = sorted(list(set([student.section for student in students])))
    return jsonify(sections)

# Student checkout UI
@app.route('/admin/checkout', methods=['GET'])
@login_required
def admin_student_checkout():
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))

    school_settings = SchoolSettings.query.first()
    grades = sorted(list(set([s.grade for s in Student.query.all()])))
    return render_template('admin_checkout.html', school_settings=school_settings, grades=grades)

@app.route('/admin/checkout/sections')
@login_required
def api_checkout_sections():
    grade = request.args.get('grade')
    if not grade:
        return jsonify([])
    students = Student.query.filter_by(grade=grade).all()
    sections = sorted(list(set([s.section for s in students])))
    return jsonify(sections)

@app.route('/admin/checkout/students')
@login_required
def api_checkout_students():
    grade = request.args.get('grade')
    section = request.args.get('section')
    q = Student.query
    if grade:
        q = q.filter_by(grade=grade)
    if section:
        q = q.filter_by(section=section)
    students = q.all()
    unique = {}
    for s in students:
        if s.civil_id not in unique:
            unique[s.civil_id] = {
                'civil_id': s.civil_id,
                'name': s.name,
                'grade': s.grade,
                'section': s.section
            }
    # sort by name asc
    result = sorted(unique.values(), key=lambda x: x['name'])
    return jsonify(result)

@app.route('/admin/checkout/save', methods=['POST'])
@login_required
def api_checkout_save():
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        return jsonify({'success': False, 'message': 'غير مصرح لك'}), 403

    data = request.get_json() or {}
    student_civil_id = data.get('student_civil_id')
    period_value = data.get('period')
    student = Student.query.filter_by(civil_id=student_civil_id).first()
    if not student:
        return jsonify({'success': False, 'message': 'الطالب غير موجود'}), 400

    # التحقق من اختيار الحصة
    valid_periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']
    if not period_value or period_value not in valid_periods:
        return jsonify({'success': False, 'message': 'الرجاء اختيار الحصة بشكل صحيح'}), 400

    # ضمان وجود عمود period في قاعدة البيانات إذا تم إنشاء الجدول سابقاً بدون هذا العمود
    try:
        result = db.session.execute(text("PRAGMA table_info(student_checkout)"))
        columns = [row[1] for row in result.fetchall()]
        if 'period' not in columns:
            db.session.execute(text("ALTER TABLE student_checkout ADD COLUMN period VARCHAR(20) NOT NULL DEFAULT 'الأولى'"))
            db.session.commit()
    except Exception as e:
        # لا نوقف العملية إذا فشل التعديل، سنحاول الإدراج وقد يفشل عندها برسالة واضحة
        print(f"تعذر تعديل جدول student_checkout لإضافة عمود period: {e}")

    now_kw = get_kuwait_time()
    record = StudentCheckout(
        student_civil_id=student.civil_id,
        student_name=student.name,
        grade=student.grade,
        section=student.section,
        period=period_value,
        checkout_date=now_kw.date(),
        checkout_time=now_kw.time().replace(second=0, microsecond=0),
        teacher_civil_id=session.get('civil_id'),
        teacher_name=session.get('name') or ''
    )
    db.session.add(record)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/admin/checkout/report_data')
@login_required
def api_checkout_report_data():
    if session.get('role') not in ['مشرف', 'مشرف جناح', 'أخصائي']:
        return jsonify({'success': False, 'message': 'غير مصرح لك'}), 403
    date_str = request.args.get('date')
    try:
        if not date_str:
            return jsonify({'success': True, 'records': []})
        report_date = datetime.strptime(date_str, '%Y-%m-%d').date()
    except Exception:
        return jsonify({'success': False, 'message': 'تاريخ غير صالح'}), 400

    records = StudentCheckout.query.filter_by(checkout_date=report_date).order_by(StudentCheckout.checkout_time.asc()).all()
    result = [
        {
            'idx': i + 1,
            'student_name': r.student_name,
            'civil_id': r.student_civil_id,
            'grade': r.grade,
            'section': r.section,
            'checkout_time': r.checkout_time.strftime('%H:%M') if r.checkout_time else '',
            'period': r.period,
        }
        for i, r in enumerate(records)
    ]
    return jsonify({'success': True, 'records': result})

@app.route('/admin/create_summons_table')
@login_required
def create_summons_table():
    """إنشاء جدول الاستدعاءات في قاعدة البيانات"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin'))
    
    try:
        # ترحيل واحد لإسقاط الأعمدة غير المرغوبة عبر إعادة إنشاء الجدول
        with db.engine.begin() as conn:
            inspector = inspect(conn)
            columns = [c['name'] for c in inspector.get_columns('summons')]
            # إذا كانت الأعمدة القديمة موجودة، ننفذ عملية النسخ وإعادة الإنشاء
            if any(name in columns for name in ['class_start_date','class_end_date','class_days','violation_reason','additional_notes','created_by','updated_at']):
                conn.execute(text('ALTER TABLE summons RENAME TO summons_old'))
                conn.execute(text('''
                    CREATE TABLE summons (
                        id INTEGER PRIMARY KEY,
                        student_civil_id VARCHAR(20) NOT NULL,
                        student_name VARCHAR(100) NOT NULL,
                        grade VARCHAR(20) NOT NULL,
                        section VARCHAR(10) NOT NULL,
                        summons_date DATE NOT NULL,
                        reason TEXT NOT NULL,
                        subject VARCHAR(100) NOT NULL,
                        teacher_civil_id VARCHAR(20) NOT NULL,
                        teacher_name VARCHAR(100) NOT NULL,
                        created_by_civil_id VARCHAR(20) NOT NULL,
                        created_by_name VARCHAR(100) NOT NULL,
                        created_at DATETIME,
                        status VARCHAR(20)
                    )
                '''))
                # نسخ البيانات مع تحويل violation_reason -> reason والتجاهل للباقي
                # قد لا توجد بعض الأعمدة في الجدول القديم؛ نستخدم IFNULL/COALESCE حيث يلزم
                safe_cols = [c['name'] for c in inspector.get_columns('summons_old')]
                has_violation = 'violation_reason' in safe_cols
                reason_expr = 'violation_reason' if has_violation else 'reason'
                conn.execute(text(f'''
                    INSERT INTO summons (
                        id, student_civil_id, student_name, grade, section, summons_date, reason, subject,
                        teacher_civil_id, teacher_name, created_by_civil_id, created_by_name, created_at, status
                    )
                    SELECT id, student_civil_id, student_name, grade, section, summons_date, {reason_expr}, subject,
                           teacher_civil_id, teacher_name, created_by_civil_id, created_by_name, created_at, status
                    FROM summons_old
                '''))
                conn.execute(text('DROP TABLE summons_old'))
        flash('تمت تهيئة جدول الاستدعاءات وتحديث هيكله بنجاح', 'success')
    except Exception as e:
        flash(f'حدث خطأ أثناء ترحيل/إنشاء الجدول: {str(e)}', 'error')
    
    return redirect(url_for('admin_summons'))

@app.route('/admin/pledges', methods=['GET', 'POST'])
@login_required
def admin_pledges():
    """صفحة إدارة التعهدات - للمشرف ومشرف الجناح فقط"""
    # التحقق من الصلاحية
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    school_settings = get_school_settings()
    
    if request.method == 'POST':
        student_civil_id = request.form.get('student_civil_id', '').strip()
        violation_reason = request.form.get('violation_reason', '').strip()
        additional_notes = request.form.get('additional_notes', '').strip()
        pledge_date = request.form.get('pledge_date', '').strip()
        
        if student_civil_id and violation_reason and pledge_date:
            try:
                # جلب بيانات الطالب
                student = Student.query.get(student_civil_id)
                if not student:
                    flash('الطالب غير موجود', 'error')
                    return redirect(url_for('admin_pledges'))
                
                # تحويل تاريخ التعهد
                pledge_date_obj = datetime.strptime(pledge_date, '%Y-%m-%d').date()
                
                # منع تسجيل تعهد مكرر لنفس الطالب في نفس التاريخ
                existing_pledge = Pledge.query.filter(
                    Pledge.student_civil_id == student_civil_id,
                    Pledge.pledge_date == pledge_date_obj
                ).first()
                if existing_pledge:
                    flash('لا يمكن تسجيل تعهد لنفس الطالب في نفس التاريخ', 'error')
                    return redirect(url_for('admin_pledges'))
                
                pledge = Pledge(
                    student_civil_id=student_civil_id,
                    student_name=student.name,
                    grade=student.grade,
                    section=student.section,
                    pledge_date=pledge_date_obj,
                    violation_reason=violation_reason,
                    additional_notes=additional_notes,
                    created_by=session['civil_id']
                )
                db.session.add(pledge)
                db.session.commit()
                
                # تسجيل العملية في سجل العمليات
                log_activity(
                    operation_type='إضافة',
                    table_name='pledge',
                    record_id=str(pledge.id),
                    new_data={
                        'student_name': student.name,
                        'violation_reason': violation_reason,
                        'pledge_date': pledge_date
                    },
                    description=f'تم إضافة تعهد للطالب: {student.name}'
                )
                
                flash('تم إضافة التعهد بنجاح', 'success')
            except Exception as e:
                db.session.rollback()
                flash(f'حدث خطأ أثناء إضافة التعهد: {str(e)}', 'error')
        else:
            flash('يرجى ملء جميع الحقول المطلوبة', 'error')
    
    # جلب جميع التعهدات
    pledges = Pledge.query.order_by(Pledge.created_at.desc()).all()
    
    # جلب البيانات للقوائم المنسدلة
    students = Student.query.all()
    violations = Violation.query.all()
    
    # جلب الصفوف والشعب بدون تكرار ومرتبة تصاعدياً
    grades = db.session.query(Student.grade).distinct().order_by(Student.grade.asc()).all()
    sections = db.session.query(Student.section).distinct().order_by(Student.section.asc()).all()
    
    return render_template('admin_pledges.html', 
                         pledges=pledges,
                         students=students,
                         violations=violations,
                         grades=[g[0] for g in grades],
                         sections=[s[0] for s in sections],
                         school_settings=school_settings,
                         today_date=get_kuwait_time().strftime('%Y-%m-%d'),
                         session=session,
                         user_role=session.get('role'))

@app.route('/admin/pledges/edit/<int:pledge_id>', methods=['GET', 'POST'])
@login_required
def edit_pledge(pledge_id):
    """تعديل تعهد - للمشرف ومشرف الجناح فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    pledge = Pledge.query.get_or_404(pledge_id)
    
    # التحقق من الصلاحية للتعديل (المشرف أو منشئ التعهد)
    if session.get('role') != 'مشرف' and pledge.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لتعديل هذا التعهد', 'error')
        return redirect(url_for('admin_pledges'))
    
    if request.method == 'POST':
        violation_reason = request.form.get('violation_reason', '').strip()
        additional_notes = request.form.get('additional_notes', '').strip()
        pledge_date = request.form.get('pledge_date', '').strip()
        
        if violation_reason and pledge_date:
            try:
                old_data = {
                    'violation_reason': pledge.violation_reason,
                    'additional_notes': pledge.additional_notes,
                    'pledge_date': str(pledge.pledge_date)
                }
                
                pledge.violation_reason = violation_reason
                pledge.additional_notes = additional_notes
                pledge.pledge_date = datetime.strptime(pledge_date, '%Y-%m-%d').date()
                pledge.updated_at = get_kuwait_time()
                db.session.commit()
                
                # تسجيل العملية في سجل العمليات
                log_activity(
                    operation_type='تعديل',
                    table_name='pledge',
                    record_id=str(pledge.id),
                    old_data=old_data,
                    new_data={
                        'violation_reason': violation_reason,
                        'additional_notes': additional_notes,
                        'pledge_date': pledge_date
                    },
                    description=f'تم تعديل تعهد الطالب: {pledge.student_name}'
                )
                
                flash('تم تعديل التعهد بنجاح', 'success')
                return redirect(url_for('admin_pledges'))
            except Exception as e:
                db.session.rollback()
                flash(f'حدث خطأ أثناء تعديل التعهد: {str(e)}', 'error')
        else:
            flash('يرجى ملء جميع الحقول المطلوبة', 'error')
    
    # جلب البيانات للقوائم المنسدلة
    violations = Violation.query.all()
    
    return render_template('edit_pledge.html', pledge=pledge, violations=violations)

@app.route('/admin/pledges/delete/<int:pledge_id>', methods=['POST'])
@login_required
def delete_pledge(pledge_id):
    """حذف تعهد - للمشرف ومشرف الجناح فقط"""
    print(f"DEBUG: delete_pledge called with pledge_id: {pledge_id}")
    print(f"DEBUG: session role: {session.get('role')}")
    print(f"DEBUG: session civil_id: {session.get('civil_id')}")
    
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    pledge = Pledge.query.get_or_404(pledge_id)
    print(f"DEBUG: pledge found: {pledge.student_name}")
    print(f"DEBUG: pledge.created_by: {pledge.created_by}")
    
    # التحقق من الصلاحية للحذف (المشرف أو منشئ التعهد)
    print(f"DEBUG: Comparing created_by '{pledge.created_by}' with session.civil_id '{session.get('civil_id')}'")
    print(f"DEBUG: Are they equal? {pledge.created_by == session.get('civil_id')}")
    print(f"DEBUG: created_by type: {type(pledge.created_by)}, session.civil_id type: {type(session.get('civil_id'))}")
    
    if session.get('role') != 'مشرف' and pledge.created_by != session.get('civil_id'):
        print(f"DEBUG: Permission denied - role: {session.get('role')}, created_by: {pledge.created_by}, session.civil_id: {session.get('civil_id')}")
        flash('ليس لديك صلاحية لحذف هذا التعهد', 'error')
        return redirect(url_for('admin_pledges'))
    
    try:
        student_name = pledge.student_name
        db.session.delete(pledge)
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='حذف',
            table_name='pledge',
            record_id=str(pledge.id),
            old_data={'student_name': student_name},
            description=f'تم حذف تعهد الطالب: {student_name}'
        )
        
        print(f"DEBUG: Pledge deleted successfully: {student_name}")
        flash('تم حذف التعهد بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        print(f"DEBUG: Error deleting pledge: {str(e)}")
        flash(f'حدث خطأ أثناء حذف التعهد: {str(e)}', 'error')
    
    print("DEBUG: Redirecting to admin_pledges")
    return redirect(url_for('admin_pledges'))

# ======================== إدارة الفصول ========================

@app.route('/admin/classes', methods=['GET', 'POST'])
@login_required
def admin_classes():
    """صفحة إدارة الفصول - للمشرف ومشرف الجناح فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    if request.method == 'POST':
        try:
            # جلب البيانات من النموذج
            student_civil_id = request.form['student_civil_id']
            class_start_date = datetime.strptime(request.form['class_start_date'], '%Y-%m-%d').date()
            class_days = int(request.form['class_days'])
            violation_reason = request.form['violation_reason']
            additional_notes = request.form.get('additional_notes', '')
            
            # جلب بيانات الطالب
            student = Student.query.get(student_civil_id)
            if not student:
                flash('الطالب غير موجود', 'error')
                return redirect(url_for('admin_classes'))
            
            # منع تكرار فصل لنفس الطالب في نفس تاريخ البداية
            existing_same_day = Class.query.filter(
                Class.student_civil_id == student_civil_id,
                Class.class_start_date == class_start_date
            ).first()
            if existing_same_day:
                flash('لا يمكن تسجيل فصل لنفس الطالب في نفس تاريخ البداية', 'error')
                return redirect(url_for('admin_classes'))
            
            # حساب تاريخ نهاية الفصل
            class_end_date = calculate_class_end_date(class_start_date, class_days)
            
            # إنشاء الفصل الجديد
            new_class = Class(
                student_civil_id=student_civil_id,
                student_name=student.name,
                grade=student.grade,
                section=student.section,
                class_start_date=class_start_date,
                class_end_date=class_end_date,
                class_days=class_days,
                violation_reason=violation_reason,
                additional_notes=additional_notes,
                created_by=session['civil_id']
            )
            
            # تحديث حالة الفصل
            new_class.update_status()
            
            db.session.add(new_class)
            db.session.commit()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='إضافة',
                table_name='class',
                record_id=str(new_class.id),
                new_data={
                    'student_name': student.name,
                    'grade': student.grade,
                    'section': student.section,
                    'class_start_date': str(class_start_date),
                    'class_end_date': str(class_end_date),
                    'class_days': class_days,
                    'violation_reason': violation_reason
                },
                description=f'تم تسجيل فصل للطالب: {student.name}'
            )
            
            flash('تم تسجيل الفصل بنجاح', 'success')
            return redirect(url_for('admin_classes'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء تسجيل الفصل: {str(e)}', 'error')
    
    # جلب البيانات للعرض
    classes = Class.query.order_by(Class.created_at.desc()).all()
    
    # تحديث حالة جميع الفصول
    update_all_classes_status()
    
    # جلب البيانات المطلوبة للنموذج
    students = Student.query.order_by(Student.grade, Student.section, Student.name).all()
    violations = Violation.query.all()
    
    # جلب الصفوف والشعب بدون تكرار
    grades = sorted(list(set([student.grade for student in students])))
    sections = sorted(list(set([student.section for student in students])))
    
    # حساب التاريخ الافتراضي (اليوم + 1)
    today = get_kuwait_time().date()
    default_date = get_next_working_day(today)
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    
    return render_template('admin_classes.html', 
                         classes=classes,
                         students=students,
                         violations=violations,
                         grades=grades,
                         sections=sections,
                         default_date=default_date,
                         school_settings=school_settings,
                         current_year=current_year)

@app.route('/admin/classes/edit/<int:class_id>', methods=['GET', 'POST'])
@login_required
def edit_class(class_id):
    """تعديل فصل - للمشرف أو منشئ الفصل فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    class_item = Class.query.get_or_404(class_id)
    
    # التحقق من الصلاحية للتعديل (المشرف أو منشئ الفصل)
    if session.get('role') != 'مشرف' and class_item.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لتعديل هذا الفصل', 'error')
        return redirect(url_for('admin_classes'))
    
    if request.method == 'POST':
        try:
            # جلب البيانات من النموذج
            class_start_date = datetime.strptime(request.form['class_start_date'], '%Y-%m-%d').date()
            class_days = int(request.form['class_days'])
            violation_reason = request.form['violation_reason']
            additional_notes = request.form.get('additional_notes', '')
            
            # حفظ البيانات القديمة للتسجيل
            old_data = {
                'student_name': class_item.student_name,
                'class_start_date': str(class_item.class_start_date),
                'class_end_date': str(class_item.class_end_date),
                'class_days': class_item.class_days,
                'violation_reason': class_item.violation_reason
            }
            
            # حساب تاريخ نهاية الفصل الجديد
            class_end_date = calculate_class_end_date(class_start_date, class_days)
            
            # تحديث البيانات
            class_item.class_start_date = class_start_date
            class_item.class_end_date = class_end_date
            class_item.class_days = class_days
            class_item.violation_reason = violation_reason
            class_item.additional_notes = additional_notes
            class_item.updated_at = get_kuwait_time()
            
            # تحديث حالة الفصل
            class_item.update_status()
            
            db.session.commit()
            
            # تحديث حالة جميع الفصول
            update_all_classes_status()
            
            # تسجيل العملية في سجل العمليات
            log_activity(
                operation_type='تعديل',
                table_name='class',
                record_id=str(class_item.id),
                old_data=old_data,
                new_data={
                    'student_name': class_item.student_name,
                    'class_start_date': str(class_start_date),
                    'class_end_date': str(class_end_date),
                    'class_days': class_days,
                    'violation_reason': violation_reason
                },
                description=f'تم تعديل فصل الطالب: {class_item.student_name}'
            )
            
            flash('تم تعديل الفصل بنجاح', 'success')
            return redirect(url_for('admin_classes'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'حدث خطأ أثناء تعديل الفصل: {str(e)}', 'error')
    
    # جلب البيانات المطلوبة للنموذج
    violations = Violation.query.all()
    
    school_settings = get_school_settings()
    current_year = get_kuwait_time().year
    
    return render_template('edit_class.html', 
                         class_item=class_item,
                         violations=violations,
                         school_settings=school_settings,
                         current_year=current_year)

@app.route('/admin/classes/delete/<int:class_id>', methods=['POST'])
@login_required
def delete_class(class_id):
    """حذف فصل - للمشرف أو منشئ الفصل فقط"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    class_item = Class.query.get_or_404(class_id)
    
    # التحقق من الصلاحية للحذف (المشرف أو منشئ الفصل)
    if session.get('role') != 'مشرف' and class_item.created_by != session.get('civil_id'):
        flash('ليس لديك صلاحية لحذف هذا الفصل', 'error')
        return redirect(url_for('admin_classes'))
    
    try:
        student_name = class_item.student_name
        db.session.delete(class_item)
        db.session.commit()
        
        # تسجيل العملية في سجل العمليات
        log_activity(
            operation_type='حذف',
            table_name='class',
            record_id=str(class_item.id),
            old_data={'student_name': student_name},
            description=f'تم حذف فصل الطالب: {student_name}'
        )
        
        flash('تم حذف الفصل بنجاح', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'حدث خطأ أثناء حذف الفصل: {str(e)}', 'error')
    
    return redirect(url_for('admin_classes'))

@app.route('/admin/classes/update_status', methods=['POST'])
@login_required
def update_classes_status():
    """تحديث حالة جميع الفصول - للمشرف فقط"""
    if session.get('role') != 'مشرف':
        flash('ليس لديك صلاحية للوصول لهذه الصفحة', 'error')
        return redirect(url_for('admin_dashboard'))
    
    try:
        updated_count = update_all_classes_status()
        if updated_count > 0:
            flash(f'تم تحديث حالة {updated_count} فصل بنجاح', 'success')
        else:
            flash('جميع الفصول محدثة بالفعل', 'info')
    except Exception as e:
        flash(f'حدث خطأ أثناء تحديث حالة الفصول: {str(e)}', 'error')
    
    return redirect(url_for('admin_classes'))

@app.route('/api/students/filter')
@login_required
def api_students_filter():
    """API لجلب الطلاب حسب الصف والشعبة"""
    if session.get('role') not in ['مشرف', 'مشرف جناح']:
        return jsonify({'error': 'ليس لديك صلاحية للوصول لهذه الصفحة'}), 403
    
    grade = request.args.get('grade')
    section = request.args.get('section')
    
    query = Student.query
    
    if grade:
        query = query.filter(Student.grade == grade)
    if section:
        query = query.filter(Student.section == section)
    
    students = query.order_by(Student.name.asc()).all()
    
    return jsonify([{
        'civil_id': student.civil_id,
        'name': student.name,
        'grade': student.grade,
        'section': student.section
    } for student in students])

@app.route('/api/attendance/summary')
@login_required
def api_attendance_summary():
    """إرجاع قائمة الغياب لليوم المحدد مع فلاتر اختيارية للصف والشعبة.
    Query params:
      - date: YYYY-MM-DD (required)
      - grade: optional
      - section: optional
    """
    try:
        date_str = request.args.get('date')
        grade = request.args.get('grade')
        section = request.args.get('section')

        if not date_str:
            return jsonify({'success': False, 'message': 'يجب تحديد التاريخ'}), 400

        try:
            target_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        except Exception:
            return jsonify({'success': False, 'message': 'تنسيق التاريخ غير صالح'}), 400

        # استرجاع كل سجلات الحصص في ذلك التاريخ، مع فلترة الصف/الشعبة إن زُوّدت
        query = Attendance.query.filter_by(date=target_date)
        if grade:
            query = query.filter_by(grade=grade)
        if section:
            query = query.filter_by(section=section)

        records = query.all()

        absent_ids_set = set()
        for rec in records:
            try:
                data = json.loads(rec.attendance_data) if rec.attendance_data else {}
            except Exception:
                data = {}
            # attendance_data: { civil_id: 'present'|'late'|'absent'|'none' }
            for civil_id, status in data.items():
                if status == 'absent':
                    absent_ids_set.add(str(civil_id))

        absent_students = []
        if absent_ids_set:
            # جلب بيانات الطلاب المتغيبين من جدول الطلاب
            students_q = Student.query.filter(Student.civil_id.in_(list(absent_ids_set)))
            if grade:
                students_q = students_q.filter_by(grade=grade)
            if section:
                students_q = students_q.filter_by(section=section)
            for st in students_q.all():
                absent_students.append({
                    'civil_id': st.civil_id,
                    'name': st.name,
                    'grade': st.grade,
                    'section': st.section
                })

        return jsonify({
            'success': True,
            'date': target_date.isoformat(),
            'grade': grade,
            'section': section,
            'absent_students': absent_students,
            'count': len(absent_students)
        })
    except Exception as e:
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء جلب ملخص الغياب: {str(e)}'}), 500


@app.route('/api/attendance/period-matrix')
@login_required
def api_attendance_period_matrix():
    """مصدر بيانات يعيد مصفوفة الغياب/الحضور لكل الحصص في يوم محدد لصف وشعبة.
    Query params: date (YYYY-MM-DD) required, grade optional, section optional
    """
    try:
        date_str = request.args.get('date')
        grade = request.args.get('grade')
        section = request.args.get('section')
        if not date_str:
            return jsonify({'success': False, 'message': 'يجب تحديد التاريخ'}), 400
        try:
            target_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        except Exception:
            return jsonify({'success': False, 'message': 'تنسيق التاريخ غير صالح'}), 400

        # الحصص المعتمدة ترتيباً
        periods = ['الأولى','الثانية','الثالثة','الرابعة','الخامسة','السادسة','السابعة']

        # الطلاب (إن زُوّد الصف والشعبة)
        students_query = Student.query
        if grade:
            students_query = students_query.filter_by(grade=grade)
        if section:
            students_query = students_query.filter_by(section=section)
        # ترتيب الطلاب: الصف ثم الشعبة ثم الاسم
        students = students_query.order_by(Student.grade, Student.section, Student.name).all()
        students_list = [{'civil_id': s.civil_id, 'name': s.name, 'grade': s.grade, 'section': s.section} for s in students]

        # جلب السجلات لكل الحصص
        records_q = Attendance.query.filter_by(date=target_date)
        if grade:
            records_q = records_q.filter_by(grade=grade)
        if section:
            records_q = records_q.filter_by(section=section)
        records = records_q.all()

        # بناء قاموس: period -> attendance_data dict (فقط الحصص المسجلة)
        period_to_data = {p: {} for p in periods}
        period_to_teacher = {p: None for p in periods}
        period_to_subject = {p: None for p in periods}
        recorded_periods_set = set()
        for rec in records:
            # تجاهل الحصص غير المعرفة مسبقاً
            if rec.period not in periods:
                continue
            try:
                data = json.loads(rec.attendance_data) if rec.attendance_data else {}
            except Exception:
                data = {}
            period_to_data[rec.period].update(data)
            # اسم المعلم: أول كلمتين فقط
            try:
                short_name = None
                if rec.teacher_name:
                    parts = str(rec.teacher_name).strip().split()
                    short_name = ' '.join(parts[:2]) if parts else None
                period_to_teacher[rec.period] = short_name or rec.teacher_name
            except Exception:
                period_to_teacher[rec.period] = rec.teacher_name
            recorded_periods_set.add(rec.period)
            try:
                # استرجاع المادة من جدول المستخدمين (إن وجدت)
                teacher_user = User.query.filter_by(civil_id=rec.teacher_id).first()
                period_to_subject[rec.period] = getattr(teacher_user, 'subject', None) if teacher_user else None
            except Exception:
                period_to_subject[rec.period] = None

        # مصفوفة: لكل طالب ولكل حصة
        matrix = {}
        totals_present = 0
        totals_late = 0
        totals_absent = 0
        period_stats = {p: {'present': 0, 'late': 0, 'absent': 0} for p in periods}
        for st in students:
            row = {}
            for p in periods:
                # إذا لم تكن هناك حصة مسجلة، تبقى الخلية فارغة
                if p not in recorded_periods_set:
                    row[p] = None
                    continue
                status = period_to_data.get(p, {}).get(str(st.civil_id))
                # إذا كانت الحصة مسجلة ولم تُحدد حالة الطالب، اتركها فارغة
                row[p] = status if status in ('present','late','absent') else None
                if row[p] == 'present':
                    totals_present += 1
                    period_stats[p]['present'] += 1
                elif row[p] == 'late':
                    totals_late += 1
                    period_stats[p]['late'] += 1
                elif row[p] == 'absent':
                    totals_absent += 1
                    period_stats[p]['absent'] += 1
            matrix[str(st.civil_id)] = row

        total_cells = len(students_list) * len(periods)

        return jsonify({
            'success': True,
            'date': target_date.isoformat(),
            'grade': grade,
            'section': section,
            'periods': periods,
            'recorded_periods': sorted(list(recorded_periods_set), key=lambda x: periods.index(x) if x in periods else 999),
            'students': students_list,
            'matrix': matrix,
            'totals': {
                'cells': total_cells,
                'present': totals_present,
                'late': totals_late,
                'absent': totals_absent
            },
            'period_teachers': period_to_teacher,
            'period_subjects': period_to_subject,
            'period_stats': period_stats
        })
    except Exception as e:
        return jsonify({'success': False, 'message': f'حدث خطأ أثناء إنشاء المصفوفة: {str(e)}'}), 500


@app.route('/admin/class_suspension_report')
@login_required
def admin_class_suspension_report():
    """صفحة طباعة الفصل والاستدعاء (عرض الفصول حسب تاريخ محدد)"""
    try:
        # السماح فقط للمشرف ومشرف الجناح
        if session.get('role') not in ['مشرف', 'مشرف جناح']:
            flash('لا تملك صلاحية الوصول إلى هذه الصفحة', 'danger')
            return redirect(url_for('admin'))

        school_settings = SchoolSettings.query.first()
        current_year = school_settings.academic_year if school_settings else None
        return render_template('admin_class_suspension_report.html', school_settings=school_settings, current_year=current_year)
    except Exception:
        return render_template('admin_class_suspension_report.html', school_settings=None, current_year=None)


@app.route('/api/class_suspensions_by_date')
@login_required
def api_class_suspensions_by_date():
    """API يرجع الفصول التي يكون التاريخ المحدد ضمن نطاقها (بداية/نهاية)."""
    try:
        date_str = request.args.get('date')
        if not date_str:
            return jsonify({'success': False, 'message': 'يرجى تحديد التاريخ'}), 400

        try:
            target_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        except Exception:
            return jsonify({'success': False, 'message': 'تنسيق التاريخ غير صحيح'}), 400

        # جلب الفصول التي يغطيها التاريخ
        classes = Class.query \
            .filter(Class.class_start_date <= target_date) \
            .filter(Class.class_end_date >= target_date) \
            .order_by(Class.grade, Class.section, Class.student_name) \
            .all()

        items = []
        for c in classes:
            items.append({
                'student_name': c.student_name,
                'grade': c.grade,
                'section': c.section,
                'class_start_date': c.class_start_date.strftime('%Y-%m-%d'),
                'class_end_date': c.class_end_date.strftime('%Y-%m-%d'),
                'violation_reason': c.violation_reason or ''
            })

        return jsonify({'success': True, 'items': items, 'count': len(items)})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/summons_by_date')
@login_required
def api_summons_by_date():
    """API يرجع جميع الاستدعاءات بحالة معلقة (pending) بدون الاعتماد على التاريخ."""
    try:
        # جلب جميع الاستدعاءات ذات الحالة المعلقة فقط
        summons_list = (
            Summons.query
            .filter(Summons.status == 'pending')
            .order_by(Summons.grade, Summons.section, Summons.student_name)
            .all()
        )

        items = []
        for s in summons_list:
            items.append({
                'student_name': s.student_name,
                'grade': s.grade,
                'section': s.section,
                'summons_date': s.summons_date.strftime('%Y-%m-%d'),
                'reason': s.reason or '',
                'teacher_name': s.teacher_name or ''
            })

        return jsonify({'success': True, 'items': items, 'count': len(items)})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/admin/absence-days')
@login_required
def admin_absence_days():
    """صفحة عدد أيام الغياب لكل طالب"""
    try:
        # التحقق من الصلاحيات
        if session.get('role') not in ['مشرف', 'مشرف جناح']:
            flash('ليس لديك صلاحية للوصول إلى هذه الصفحة', 'error')
            return redirect('/admin')
        
        return render_template('admin_absence_days.html', 
                             school_settings=get_school_settings())
    except Exception as e:
        flash(f'حدث خطأ أثناء تحميل الصفحة: {str(e)}', 'error')
        return redirect('/admin')

@app.route('/api/absence-days')
@login_required
def api_absence_days():
    """API لجلب عدد أيام الغياب لكل طالب"""
    try:
        grade = request.args.get('grade')
        section = request.args.get('section')
        
        if not grade:
            return jsonify({'success': False, 'message': 'يجب تحديد الصف'}), 400
        
        # جلب الطلاب حسب الفلاتر
        students_query = Student.query.filter_by(grade=grade)
        if section:
            students_query = students_query.filter_by(section=section)
        
        students = students_query.all()
        
        # حساب عدد أيام الغياب لكل طالب
        students_with_absence = []
        for student in students:
            # جلب سجلات الغياب للطالب
            absence_records = Attendance.query.filter(
                Attendance.attendance_data.like(f'%"{student.civil_id}": "absent"%')
            ).all()
            
            # تجميع التواريخ الفريدة للغياب
            absence_dates = set()
            for record in absence_records:
                try:
                    data = json.loads(record.attendance_data)
                    if str(student.civil_id) in data and data[str(student.civil_id)] == 'absent':
                        absence_dates.add(record.date)
                except:
                    continue
            
            students_with_absence.append({
                'civil_id': student.civil_id,
                'name': student.name,
                'grade': student.grade,
                'section': student.section,
                'absence_days': len(absence_dates)
            })
        
        # ترتيب حسب عدد أيام الغياب (تنازلي)
        students_with_absence.sort(key=lambda x: x['absence_days'], reverse=True)
        
        return jsonify({
            'success': True,
            'students': students_with_absence
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'حدث خطأ: {str(e)}'}), 500

# إضافة context processor لجعل الجلسة متاحة في جميع القوالب
@app.context_processor
def inject_session():
    from flask import session
    return dict(session=session)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

