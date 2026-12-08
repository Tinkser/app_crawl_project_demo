import sys
import time
import requests
import json
import argparse
from datetime import datetime

from openpyxl import load_workbook

import tools as h

EXCEL_PATH = '20260910-全部车长.xlsx'
OUTPUT_JSONL = 'data.jsonl'
LOGIN_EXPIRED_CODES = {401, 403, 10001, 10002, 10003, 10004, 10010}


def login_expired(payload):
    """判断接口是否提示登录/token/session 已失效。"""
    if not isinstance(payload, dict):
        return False
    ret = payload.get('ret')
    msg = str(payload.get('msg') or payload.get('message') or '').lower()
    keywords = ('登录过期', '请登录', '未登录', 'token', 'session', 'login expired', 'unauthorized')
    return ret in LOGIN_EXPIRED_CODES or any(k in msg for k in keywords)

# Windows PowerShell may start Python with a legacy code page; force UTF-8 so
# the Chinese API messages and price labels remain readable in the terminal.
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

url = 'https://uapi.huolala.cn'
# args 由本地 AES-CBC 函数解密；固定字段直接写在对应位置。
# args 业务参数使用可直接编辑的 Python 明文字典；发送前仍由 encrypt_args 编码。
BUSINESS = {'addr_list':[{'addr':'合肥市-高新技术产业开发区-城西桥家园西支路与燕子河路交叉口东南方向163米左右','city_id':1046,'city_name':'合肥','contacts_name':'','contacts_phone_no':'18195001449','district_name':'蜀山区','house_number':'','lat_lon':{'lat':31.826222,'lon':117.076341},'lat_lon_gcj':{'lat':31.824383533656746,'lon':117.08194161659547},'name':'城西桥家园D区-D7栋','place_type':'1','poi_id':'20266871601755099278'},{'addr':'广州市-越秀区-北京街道中山四路333号335号(城隍庙对面)','city_id':1001,'city_name':'广州市','contacts_name':'理查','contacts_phone_no':'13177735600','district_name':'越秀区','house_number':'adc','lat_lon':{'lat':23.128135,'lon':113.265576},'lat_lon_gcj':{'lat':23.125459295874983,'lon':113.27090627449758},'name':'万方字画文玩商都(东门)','place_type':'9','poi_id':'20017866444675101177'}],'c2b_flag':1,'city_id':1046,'city_info_revision':862,'client_edition':'NORMAL_VERSION','commodity_info':{'bizLine':'ATTV_BIZ_LINE_XB'},'disable_oneprice':0,'hit_new_normal_version':1,'invoice_type':0,'is_freeway':0,'is_reserve':0,'order_service_type':1,'order_time':1788794947,'payment_type':0,'payment_entry_ab':1,'porterage_calculate_info':{'porterage_type':0},'price_scene':11,'send_type':0,'spec_req':[],'standard_order_vehicle_id':115,'std_tag':['厢式货车','平板货车','高栏货车'],'order_vehicle_id':1734}


BASE_QUERY = {'_m': 'price_index_calculate_v2',
 'os': 'android',
 'device_id': '520a302d48527bb9',
 'os_version': '32',
 'h_device_id': '520a302d48527bb9',
 'channel': 'SZ-Y-A-Y-baidu_captcha',
 'user_md5': '81a09d95af53acd531b1b7c3f389d0aa',
 'device_type': 'Pixel 5',
 'version': '7.3.52',
 'revision': '7352',
 'token': 'cd873f1b640c4d4aaebf1a4a407f7953',
 'android_id': '520a302d48527bb9',
 'brand': 'google',
 'oaid': 'cf7b20ab2d80a2584fd394fbdd0b943c'
              }
# 默认查询路线；地址会先通过货拉拉地图接口转换为 POI、city_id 和经纬度，
# 再写入 BUSINESS['addr_list']，无需手工填写坐标和 poi_id。
DEFAULT_ROUTE = {
    'origin_keyword': '上海市嘉定区朱桥镇朱戴路511号',
    'origin_city': '上海',
    'destination_keyword': '浙江省杭州市富阳区大源镇孔雀路6号',
    'destination_city': '杭州',
}


def query_location(keyword, city, timeout=30):
    """通过货拉拉地图 POI 接口把地址解析成标准位置。"""
    query = {
        'token': BASE_QUERY['token'],
        'user_md5': BASE_QUERY['user_md5'],
        'channel_id': '10101',
        '_su': h.make_request_serial(),
        'device_id': BASE_QUERY['device_id'],
        'os': BASE_QUERY['os'],
        'os_version': BASE_QUERY['os_version'],
        'channel': 'huolala',
        'device_type': 'Pixel5',
        'sdkSignVersion': '1',
        'version': BASE_QUERY['version'],
        'revision': BASE_QUERY['revision'],
        '_t': str(int(time.time())),
        'sdkVer': 'uapp-1.4.7.20260824170457',
        'network_type': 'Wifi',
        'brand': BASE_QUERY['brand'],
    }
    response = requests.post(
        'https://map-api.huolala.cn/lbs-map/map/place/v3',
        params=query,
        json={'kw': keyword.replace(' ', '').lstrip(','), 'city': city, 'enableFuzzy': False},
        headers={'User-Agent': 'okhttp/4.10.0', 'Content-Type': 'application/json'},
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    poi_list = (payload.get('data') or {}).get('poi') or []
    if payload.get('ret') != 0 or not poi_list:
        raise RuntimeError(payload.get('msg') or f'没有找到地址：{keyword}')
    return poi_list[0]


def location_to_business_address(poi):
    """把地图 POI 返回值转换成价格接口 addr_list 项。"""
    location = poi.get('location') or {}
    city_id = int(poi.get('cityId') or poi.get('city_id'))
    city_name = poi.get('city_name') or poi.get('city') or ''
    return {
        'addr': poi.get('address') or poi.get('address_new') or '',
        'city_id': city_id,
        'city_name': city_name,
        'contacts_name': '',
        'contacts_phone_no': '',
        'district_name': poi.get('district_name') or poi.get('area') or '',
        'house_number': '',
        'lat_lon': {'lat': location.get('lat'), 'lon': location.get('lon')},
        'lat_lon_gcj': {'lat': location.get('lat'), 'lon': location.get('lon')},
        'name': poi.get('name') or '',
        'place_type': '1',
        'poi_id': poi.get('uid') or poi.get('hllId') or '',
    }


def fetch_city_vehicles(city_id, revision=None, timeout=30):
    """读取 city_info 中的车型列表，返回标准化车型字典。"""
    revision = int(revision or BUSINESS.get('city_info_revision') or 0)
    params = dict(BASE_QUERY)
    params.update({'_m': 'city_info', '_t': str(int(time.time()))})
    args = {
        'city_id': int(city_id), 'revision': revision,
        'fetch_vehicle_price': 1, 'fetch_spec_req': 1,
        'fetch_vehicle_std': 1, 'device_unique_id': BASE_QUERY['device_id'],
        'is_new_image': 1, 'lat_lon': {'lat': 0, 'lon': 0},
    }
    params['args'] = json.dumps(args, ensure_ascii=False, separators=(',', ':'))
    response = requests.get(url, params=params, headers={'User-Agent': 'okhttp/4.10.0'}, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if payload.get('ret') not in (0, '0'):
        raise RuntimeError(payload.get('msg') or f'city_info 返回错误: {payload}')
    data = payload.get('data') or {}
    city_items = data.get('city_info_item') or data.get('cityInfoItem') or []
    if city_items and isinstance(city_items[0], dict):
        data = city_items[0]
        if data.get('revision') is not None:
            BUSINESS['city_info_revision'] = int(data['revision'])
    raw = data.get('vehicle_item') or data.get('vehicleItems') or data.get('vehicle_items') or data.get('vehicleList') or data.get('vehicle_list') or []
    vehicles = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        oid = item.get('order_vehicle_id', item.get('orderVehicleId', item.get('vehicle_id')))
        sid = item.get('standard_order_vehicle_id', item.get('standardOrderVehicleId', item.get('standard_vehicle_id')))
        name = item.get('name') or item.get('vehicle_name') or item.get('order_vehicle_name') or item.get('orderVehicleName') or ''
        if oid is not None or sid is not None:
            vehicles.append({'name': str(name), 'order_vehicle_id': oid, 'standard_order_vehicle_id': sid, 'raw': item})
    return vehicles


STATIC_UNRESOLVED = {
    # This is one complete captured session tuple.  The signature is kept
    # together with its exact query timestamp/serial/trace and MobSec values.
    # Generating a new signature here is not equivalent: the Native signer
    # also has a session-scoped 40-hex signing Nonce that is not on the wire.
    'x-sign-nonce': "NHQkcSAkNTFwcXFx",
    'x-sign-timestamp': "1788794347",
    'x-sign-signature': "[XVkLR,KexmuH9i3B9D6FobMqcwOoeHMMBlVj{:kP7R=",
    'x-hll-sec-ticket': "DQEAJ5UQAVJAo6pTU8TAJxoIp+0Nevc87Lw4b3wp1coZmu6Abz7ao8PxeI9Iq7zf6gJjKyTX47NNj2PevLd9Dm/M00zBPavB1Q==",
    'x-hll-sec-data': "DQEAJ5UQAUCACFKACI94oy7dXbJvfP+vvW4GiTMGn/F8lNO0rj5dLJMdRU36fhFBWTY+a6w1dHywKPshV4gI/Q70zn14ke5sm6RsrpfxjSD62hAJfmFsKSrpLKF0mEOp3zgh90M6qboFTuY7tgLQIbl+VJI5+y6bA+tfGytCU8f1P1P7TPasWgXdeOmO58BLuij8R87sF918Kck26CMcCZBsDRy1NpaRP0bkM376L3k6FuGJXMOhs87qyRyEpwFhZQ12VzDPqewt3bHeT/wqMvHeAOSsq0R4dsZ0xGoni27SIRwZcie/weAjS561KZQrToMObIwX5smbLZ3ZzgSZMjMFLOWRtH41arwhQN/iy1V6tuH0L0wXFaiiwxdGEw2rQKEaW0KJzPyNBjLyMjaE+FlqmxyHk0/6P36h0LGr4tBnbZ5dtcgDLQP5KZEHBsvlFpdVtAbvSSBREAeXVHx0EQLDguWd8n0s1jMkiUxns15yEZCD2c03DptWtECqBtkT7Ec8R/CglXf6uujwfwMk7uFG8PJAGWqCIQdUvIV3w/+jvYJWYeKwqfZZ9xBJy4c9AzqaVX2+C02aF1i9NAZA+1Xd3S/n9reO3iCS1vfq3jNaA7UIW9RcFnJbopyPj//DU6WCkj122kLIzQNcjvpHFc2IWF5aNeIVyC/rTX4nvdz8BVgYt79Kt4OT7hX2qhMV483w/+fW459z7vdVpsZSIQNjxrxzYx+SYAJNyXuQpn+esFDiL3ns/QAVzzeuv8fh6AbR1I06fzglAZzRZJgV3PtrAa60gZJ1TjMDxuYwuBYBgtkADvlFaeD31n+whAwNMyW4xYZp/wc1gZpQuSTca3jjoRFhTdchvfmIWCkn/nsAAzX3KOjTU3iVsd0x34onVgvi7JSk3z7stYIfxMsuzz3b7yQv0MLEiO6sYdR64gXAjthdDJnEKCv8lGKG4EE9GqW5nCkyFw8KPFhyfvK9QPCmbd1kjYdGziQA3zIQouWApSPv4bpyVP4Q="
}

# Native session vector captured from the current unlocked app process.  The
# 40-hex value is the hidden Nonce embedded in signature_content; the visible
# 16-char value is sent as x-sign-nonce.  They are independent fields but must
# be kept from the same native session when replaying a signature.
LOCAL_HEADER_NONCE = 'NCxuciByNXdwcXFx'
LOCAL_SIGNING_NONCE = '94000cff3436fcc0c233105d6f0025451faa37d2'

# The captured signature is only valid for this exact query tuple.  Keep the
# tuple together instead of regenerating ``_su``, ``_t`` and ``_traceId`` and
# then reusing an unrelated signature.  ``args`` is reproduced by BUSINESS
# and is byte-identical to the capture.
def build_request(*, allow_static_replay=False):
    # 逐字段赋值：公共 query 与 x-sign-* 由本地生成器计算。
    # 旧抓包的 x-hll-sec-* 不能与新 query 混用；仅在显式静态回放时注入。
    q = h.make_query(
        BASE_QUERY,
        business=BUSINESS,
        _m=BASE_QUERY['_m'],
        token=BASE_QUERY['token'],
        channel=BASE_QUERY['channel'],
        os=BASE_QUERY['os'],
        device_id=BASE_QUERY['device_id'],
        os_version=BASE_QUERY['os_version'],
        h_device_id=BASE_QUERY['h_device_id'],
        user_md5=BASE_QUERY['user_md5'],
        device_type=BASE_QUERY['device_type'],
        version=BASE_QUERY['version'],
        revision=BASE_QUERY['revision'],
        android_id=BASE_QUERY['android_id'],
        brand=BASE_QUERY['brand'],
        oaid=BASE_QUERY['oaid'],
    )
    params = {
        '_m': q['_m'],
        '_su': q['_su'],
        'os': q['os'],
        'device_id': q['device_id'],
        'os_version': q['os_version'],
        'h_device_id': q['h_device_id'],
        'channel': q['channel'],
        'user_md5': q['user_md5'],
        'device_type': q['device_type'],
        'version': q['version'],
        'revision': q['revision'],
        'token': q['token'],
        '_traceId': q['_traceId'],
        '_t': q['_t'],
        'android_id': q['android_id'],
        'brand': q['brand'],
        'oaid': q['oaid'],
        'args': q['args'],
    }
    # Native GnetEncryptInterceptor passes the URL path (including the root
    # slash) into NativeManager.a.  Keep the generated nonce and signature
    # from this same call together; replacing only the header nonce with an
    # old capture makes the signature tuple internally inconsistent.
    sign = h.make_sign_headers(
        'GET', 'uapi.huolala.cn/', params,
        timestamp=params['_t'], nonce=LOCAL_HEADER_NONCE,
        signing_nonce=LOCAL_SIGNING_NONCE,
    )
    headers = {
        'User-Agent': 'okhttp/4.10.0',
        'Accept-Encoding': 'gzip',
        'x-hll-appid-revision': 'com.lalamove.huolala.client_7352',
        'x-hll-brand': 'google',
        'x-hll-revision': '7352',
        'x-hll-iteration': 'v1382',
        'x-hll-net-lib-version': '2.2.0',
        'x-hll-white-tag': '',
        'x-hll-version': '7.3.52',
        'x-hll-city-id': str(BUSINESS['city_id']),
        '_traceid': h.make_trace_id(),
        'x-hll-user-id': 'Dev40aGg',
        'x-hll-device-type': 'Pixel 5',
        'x-hll-phone-md5': BASE_QUERY['user_md5'],
        'x-hll-device-id-encrypt': '1',
        'x-hll-route-cityid': str(BUSINESS['city_id']),
        'x-hll-appid': 'com.lalamove.huolala.client',
        'x-hll-device-id': h.encrypt_device_id(BASE_QUERY['device_id']),
        'x-hll-os-version': '32',
        'x-hll-os': 'android',
        'x-reqe1f2a3b4': 'true',
        'x-sign-nonce': sign['x-sign-nonce'],
        'x-sign-secretid': sign['x-sign-secretid'],
        'x-sign-timestamp': sign['x-sign-timestamp'],
        'x-sign-signature': sign['x-sign-signature'],
    }
    if allow_static_replay:
        headers['x-hll-sec-ticket'] = STATIC_UNRESOLVED['x-hll-sec-ticket']
        headers['x-hll-sec-data'] = STATIC_UNRESOLVED['x-hll-sec-data']
    return {'params': params, 'headers': headers, 'source': 'local_explicit_assignment',
            'mobsec_runtime_only': not allow_static_replay,
            'mobsec_pending': [] if allow_static_replay else ['x-hll-sec-ticket', 'x-hll-sec-data']}


def excel_rows(path=EXCEL_PATH):
    ws = load_workbook(path, read_only=True, data_only=True).active
    headers = [str(v).strip() if v is not None else '' for v in next(ws.iter_rows(min_row=1, max_row=1, values_only=True))]
    return [dict(zip(headers, values)) for values in ws.iter_rows(min_row=2, values_only=True)]


def run(path=EXCEL_PATH, limit=None):
    rows = excel_rows(path)
    if limit is not None:
        rows = rows[:limit]
    all_results = []
    # 逐条落盘，任务中断时保留已完成结果；不在导入阶段发起网络请求。
    # 追加写入，避免重复运行或中途异常时覆盖已有结果。
    with open(OUTPUT_JSONL, 'a', encoding='utf-8') as jsonl:
        for row in rows:
            try:
                result = run_one(row)
            except Exception as exc:
                result = {
                    'crawl_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    '唯一标识': row.get('唯一标识'),
                    '出发城市': row.get('出发城市'),
                    '目的城市': row.get('目的城市'),
                    '车型结果': [],
                    'result': 'error',
                    'error': f'{type(exc).__name__}: {exc}',
                }
                print(f"失败：{row.get('唯一标识')}，{result['error']}")
                all_results.append(result)
                jsonl.write(json.dumps(result, ensure_ascii=False, separators=(',', ':')) + '\n')
                jsonl.flush()
                print('检测到异常，已停止后续任务以降低请求风险。')
                break
            all_results.append(result)
            jsonl.write(json.dumps(result, ensure_ascii=False, separators=(',', ':')) + '\n')
            jsonl.flush()
    print(f'完成 Excel 数据：{len(all_results)} 条，写入 {OUTPUT_JSONL}')
    return


def run_one(row):
    origin_city = str(row['出发城市']).strip()
    destination_city = str(row['目的城市']).strip()
    origin_keyword = str(row['装货详细地址']).lstrip(',').strip()
    destination_keyword = str(row['卸货详细地址']).lstrip(',').strip()

    origin = query_location(origin_keyword, origin_city)
    destination = query_location(destination_keyword, destination_city)
    origin_addr = location_to_business_address(origin)
    destination_addr = location_to_business_address(destination)
    BUSINESS['addr_list'] = [origin_addr, destination_addr]
    BUSINESS['city_id'] = origin_addr['city_id']
    vehicles = fetch_city_vehicles(BUSINESS['city_id'])

    crawl_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    vehicle_results = []
    for vehicle in vehicles:
        if vehicle.get('order_vehicle_id') is None:
            continue
        BUSINESS['order_vehicle_id'] = int(vehicle['order_vehicle_id'])
        if vehicle.get('standard_order_vehicle_id') is not None:
            BUSINESS['standard_order_vehicle_id'] = int(vehicle['standard_order_vehicle_id'])
        built = build_request()
        response = requests.get(url, params=built['params'], headers=built['headers'], timeout=30)
        try:
            payload = response.json()
        except ValueError:
            payload = {'ret': response.status_code, 'msg': 'non-json response'}
        if login_expired(payload):
            raise RuntimeError(f"登录已过期或会话失效: {payload.get('msg') or payload.get('message') or payload.get('ret')}")
        summary = h.format_price_summary(payload)
        amounts = {item['name']: item['price'] for item in summary['items']}
        vehicle_results.append({
            '车型': vehicle['name'],
            'order_vehicle_id': vehicle['order_vehicle_id'],
            'standard_order_vehicle_id': vehicle.get('standard_order_vehicle_id'),
            '金额': amounts,
            'result': summary['result'],
        })
        time.sleep(0.2)

    result = {
        'crawl_time': crawl_time,
        '唯一标识': row.get('唯一标识'),
        '出发城市': origin_city,
        '目的城市': destination_city,
        '车型结果': vehicle_results,
    }
    print(f"完成：{row.get('唯一标识')}，车型 {len(vehicle_results)} 个")
    return result




if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='读取 Excel 并获取每条路线的 POI、车型和金额')
    parser.add_argument('excel', nargs='?', default=EXCEL_PATH, help='Excel 文件路径')
    parser.add_argument('-p', '--preview', type=int, metavar='N', help='只处理前 N 条数据')
    args = parser.parse_args()
    run(args.excel, args.preview)

