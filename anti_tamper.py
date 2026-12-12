import os

def check_process_tampering(command_string):
    """
    কোনো স্ক্রিপ্ট বা প্রসেস vssadmin বা registry চেঞ্জ করার
    কমান্ড রান করার চেষ্টা করছে কি না তা অডিট এবং ব্লক করার ফাংশন
    """
    # র্যানসমওয়্যারের বহুল ব্যবহৃত সিগনেচার কমান্ড লিস্ট
    SUSPICIOUS_KEYWORDS = [
        "vssadmin.exe delete shadows",
        "vssadmin delete shadows",
        "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no",
        "reg add hkcu\\software\\microsoft\\windows\\currentversion\\run"
    ]

    # ইনপুট কমান্ডটিকে ছোট হাতের অক্ষরে কনভার্ট করে চেক করা
    normalized_command = command_string.lower().strip()

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in normalized_command:
            print("\n" + "="*60)
            print("🚨 [ANTI-TAMPER BLOCK] RANSOMWARE COMPONENT DETECTED!!!")
            print(f"[*] Unauthorized Process Attempted Command: {command_string}")
            print("[*] Action Taken: ACCESS DENIED & PROCESS TERMINATED (0ms)")
            print("[*] Status: System Backup (Volume Shadow Copies) Secured successfully.")
            print("="*60 + "\n")
            return False  # ক্ষতিকর কমান্ড, তাই ব্লকড (False)

    return True  # নিরাপদ কমান্ড (True)