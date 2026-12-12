import pandas as pd
import os

# ফোল্ডারের সব ফাইলের নাম বের করছি
files = os.listdir('.')
csv_file = None

# 'files_exploit' দিয়ে শুরু হয় এমন ফাইল খুঁজছি
for f in files:
    if 'files_exploit' in f:
        csv_file = f
        break

if csv_file:
    print(f"Found file: {csv_file}. Loading now...")
    df = pd.read_csv(csv_file, low_memory=False)
    df_clean = df[['id', 'file', 'description']]
    df_clean.to_json('exploit_db.json', orient='records', indent=4)
    print("✅ Success! 'exploit_db.json' has been created.")
else:
    print("❌ Error: Could not find any file starting with 'files_exploit'.")
    print("Files found in directory:", files)