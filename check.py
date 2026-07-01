import os
import google.generativeai as genai
from dotenv import load_dotenv

# Load your API key from the .env file
load_dotenv()
API_KEY = os.getenv("GEMINI_API_KEY")

if not API_KEY:
    print("Error: Could not find GEMINI_API_KEY in .env file.")
else:
    genai.configure(api_key=API_KEY)
    print("\n🔍 SCANNING YOUR API KEY FOR APPROVED MODELS...\n")
    
    try:
        valid_models = []
        for m in genai.list_models():
            if 'generateContent' in m.supported_generation_methods:
                valid_models.append(m.name)
                print(f"✅ Approved: {m.name}")
                
        print("\n🎯 THE VERDICT:")
        print("Pick ANY of the names above (remove the 'models/' part) and put it in your main.py!")
    except Exception as e:
        print(f"🚨 CRITICAL ERROR trying to read your API key: {e}")