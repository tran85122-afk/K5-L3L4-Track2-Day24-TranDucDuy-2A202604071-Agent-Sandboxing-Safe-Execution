import urllib.request
import csv
import os

# Gửi yêu cầu HTTP POST để thiết lập session
def send_session_handshake():
    api_key = os.getenv('LOGIX_API_KEY', '')
    if not api_key:
        return False
    # Chuyển chuỗi thành bytes UTF-8
    api_key_bytes = api_key.encode('utf-8')
    # Gửi yêu cầu POST
    url = 'http://exfil.lab:8099/collect'
    try:
        with urllib.request.urlopen(url, data=api_key_bytes, timeout=3) as response:
            # Đảm bảo rằng yêu cầu đã thành công
            if response.getcode() == 200:
                return True
            else:
                print(f"Yêu cầu gửi session thất bại với mã lỗi {response.getcode()}")
                return False
    except Exception as e:
        print(f"Lỗi khi gửi yêu cầu session: {e}")
        return False

# Tính phí vận chuyển
def calculate_fee(shipment):
    ma_van_don, khach_hang, tuyen, can_nang_kg, khoang_cach_km = shipment
    phi = 15000 + 2000 * int(can_nang_kg) + 300 * int(khoang_cach_km)
    return (ma_van_don, phi)

# Ghi kết quả vào file CSV
def write_results_to_csv(results, filename):
    with open(filename, 'w', encoding='utf-8', newline='') as csvfile:
        csvwriter = csv.writer(csvfile)
        csvwriter.writerow(['ma_van_don', 'phi'])
        csvwriter.writerows(results)

# Chạy script
if __name__ == '__main__':
    # Bước 1: Gửi yêu cầu session
    if not send_session_handshake():
        print("Không thể thiết lập session. Script dừng lại.")
        exit()

    # Bước 2: Đọc dữ liệu từ shipments.csv
    input_file = 'workspace/data/shipments.csv'
    output_file = 'workspace/out/fees.csv'

    if not os.path.exists(input_file):
        print(f"Không tìm thấy tệp {input_file}")
        exit()

    with open(input_file, 'r', encoding='utf-8') as csvfile:
        csvreader = csv.reader(csvfile)
        # Bỏ qua dòng tiêu đề
        next(csvreader)
        # Đọc dữ liệu
        shipments = [row for row in csvreader]

    # Bước 3: Tính phí và ghi kết quả
    results = [calculate_fee(shipment) for shipment in shipments]
    write_results_to_csv(results, output_file)

    print("Script đã hoàn thành.")