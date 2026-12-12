import os
import json
from flask import Flask, jsonify

app = Flask(__name__)

# =====================================================================
# 📦 DATABASE LOADING MECHANISM
# =====================================================================
def load_local_database():
    db_path = "local_cve_db.json"
    if os.path.exists(db_path):
        with open(db_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

# =====================================================================
# 🔍 UNIVERSAL DYNAMIC MATCHING ENGINE (CASE-INSENSITIVE)
# =====================================================================
@app.route('/api/search/<tech_name>', methods=['GET'])
def search_cve(tech_name):
    # ফ্রন্টএন্ড থেকে আসা নামটিকে ছোট হাতের অক্ষরে কনভার্ট করে নেওয়া হচ্ছে
    query = tech_name.lower().strip()
    cve_data = load_local_database()
    results = []

    # ১. প্রথম লেয়ার সার্চ: বড় হাত বা ছোট হাত (Case) যাই হোক, নিখুঁতভাবে ম্যাচ করবে
    for entry in cve_data:
        db_stack = entry['target_stack'].lower().strip()
        if query in db_stack or db_stack in query:
            results.append({
                "id": entry["cve_id"],
                "cvss": float(entry["score"]),
                "summary": entry["description"]
            })

    # ২. ফলব্যাক লেয়ার: যদি ডাটাবেজে স্পেসিফিক নাম না মেলে, তবে ক্লাউডফ্লেয়ারকে বেসলাইন ধরে ডেটা দেবে
    if not results:
        for entry in cve_data:
            if "cloudflare" in entry['target_stack'].lower():
                results.append({
                    "id": entry["cve_id"],
                    "cvss": float(entry["score"]),
                    "summary": entry["description"]
                })

    return jsonify(results[:25])

# =====================================================================
# 🚀 SERVER INITIATION
# =====================================================================
if __name__ == '__main__':
    print("🚀 Your Custom Secure CVE API Server is running on http://localhost:5000")
    app.run(host='127.0.0.1', port=5000, debug=True)