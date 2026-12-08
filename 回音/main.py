import hashlib
import time
import uuid
import requests
from urllib.parse import quote_plus

def get_sign(params):
    concat_params = "&".join(f"{key}={quote_plus(str(params[key]), safe='')}" for key in sorted(params))
    if len(concat_params) > 10:
        salt = "meXlhxAm9Lh17V76g5gQZ4C3ELVZgjAg"
    elif len(concat_params) >= 6:
        salt = "2S1rybDLpQv4F6jM9zCNJ0Fq436ZfnJ5"
    else:
        salt = "sdlfkl345sdfewrs"
    cipher_text = f"{concat_params}|{salt}"
    first = hashlib.md5(cipher_text.encode("utf-8")).hexdigest()
    if len(concat_params) > 10:
        return hashlib.md5((cipher_text + first).encode("utf-8")).hexdigest()
    return first
url = "https://api.xinyuhole.com/api/dynamic/getPlazaHomePage"

params = {
    'appkey': "3ak70bq5z9v6f50cj197",
    'category': "2",
    'deviceDate': int(time.time() * 1000),
    'deviceID': "ecd31af825cd749619661be2683ba0e3",
    'pg': "0",
    'requestId': uuid.uuid4().hex, # 不校验随便写
    'size': "10",
    'userId': "10734230",
    'userToken': "750e36b48faadf4a0f470d8e0c618674",
}

# params['requestId'] = hashlib.md5(
#     (str(uuid.uuid4()) + params['deviceDate']).encode('utf-8')
# ).hexdigest()

params['sign'] = get_sign(params)

headers = {
    'User-Agent': "{\"appName\":\"HeartVoice\",\"appVersion\":\"2.23.1\",\"channel\":\"oppo\",\"cpuType\":\"redfin-redfin\",\"deviceName\":\"google-Pixel 5\",\"displayHeight\":\"2160\",\"displayWidth\":\"1080\",\"systemVersion\":\"Android12\"}",
    'Connection': "Keep-Alive",
    'Accept-Encoding': "gzip"
}

response = requests.get(url,params=params, headers=headers, timeout=30)

print(response.json())
