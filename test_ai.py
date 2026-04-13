import asyncio
import os
import httpx
from backend.app import load_local_env

load_local_env()

key = os.getenv("GEMINI_API_KEY")
print("KEY length:", len(key) if key else 0)

async def test():
    model = "gemini-2.0-flash"
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "contents": [{"parts": [{"text": "Hello"}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 50},
    }
    try:
        async with httpx.AsyncClient() as client:
            res = await client.post(url, params={"key": key}, json=body)
            print("Status:", res.status_code)
            if res.status_code != 200:
                print(res.text)
            else:
                print(res.json())
    except Exception as e:
        print("Exception:", e)

asyncio.run(test())
