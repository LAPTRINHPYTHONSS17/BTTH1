"""
Hệ thống Phân tích Nhật ký Bảo mật (Security Log Analyzer)
Môn học: Python
"""

# Khai báo các biến toàn cục để lưu trữ dữ liệu log
raw_logs = []
processed_logs = []


def clean_log_data():
    """
    Chức năng 1: Nhập và làm sạch dữ liệu log thô.
    Loại bỏ các ký tự đặc biệt (!@#$) và tách chuỗi thành danh sách bằng dấu ';'.
    """
    global raw_logs
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

    if not user_input.strip():
        print("Dữ liệu nhập vào trống!")
        return

    # Tạo bảng ánh xạ để loại bỏ các ký tự rác: !, @, #, $
    # Các ký tự này sẽ được ánh xạ thành None (xóa đi)
    trash_chars = "!@#$"
    mapping_table = str.maketrans("", "", trash_chars)

    # Làm sạch toàn bộ chuỗi nhập vào
    cleaned_string = user_input.translate(mapping_table)

    # Tách chuỗi thành list dựa vào dấu chấm phẩy và loại bỏ khoảng trắng thừa
    # Ở đây dùng List Comprehension để loại bỏ các phần tử rỗng nếu người dùng nhập thừa dấu ';'
    raw_logs = [log.strip() for log in cleaned_string.split(";") if log.strip()]

    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def filter_warning_logs():
    """
    Chức năng 2: Lọc các log cảnh báo mức độ cao (ERROR hoặc CRITICAL).
    Yêu cầu: Sử dụng List Comprehension và không phân biệt hoa thường.
    """
    global raw_logs, processed_logs
    print("\n--- LỌC CẢNH BÁO ---")

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not raw_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return

    # Sử dụng List Comprehension để lọc log (không phân biệt hoa thường nhờ .upper())
    processed_logs = [
        log
        for log in raw_logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]

    # Hiển thị kết quả
    if processed_logs:
        print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")
    else:
        print("Không tìm thấy cảnh báo nguy hiểm (ERROR/CRITICAL) nào.")


def mask_ip_addresses():
    """
    Chức năng 3: Mã hóa địa chỉ IP (Che giấu 2 dải số cuối).
    Biến đổi định dạng từ X.X.X.X thành X.X.*.*
    """
    global processed_logs
    print("\n--- MÃ HÓA IP ---")

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not processed_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1 và 2.")
        return []

    masked_report = []

    for log in processed_logs:
        words = log.split()
        new_words = []

        for word in words:
            # Kiểm tra xem từ đó có phải là IP không (chứa dấu chấm và có thể bóc tách ra các dải số)
            # Bẫy 2: Nếu không phải IP hoặc không đúng định dạng IP tiêu chuẩn, giữ nguyên
            if "." in word and word.count(".") == 3:
                ip_parts = word.split(".")
                # Thay thế 2 phần tử cuối bằng dấu '*'
                ip_parts[2] = "*"
                ip_parts[3] = "*"
                masked_ip = ".".join(ip_parts)
                new_words.append(masked_ip)
            else:
                new_words.append(word)

        # Ghép các từ lại thành dòng log hoàn chỉnh
        masked_report.append(" ".join(new_words))

    # In kết quả báo cáo an toàn
    print("Báo cáo log an toàn:")
    for index, log in enumerate(masked_report, start=1):
        print(f"{index}. {log}")

    return masked_report


def main_menu():
    """
    Hàm điều khiển luồng chính của chương trình (Menu chính).
    """
    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")

        choice = input("Chọn chức năng (1-4): ").strip()

        if choice == "1":
            clean_log_data()
        elif choice == "2":
            filter_warning_logs()
        elif choice == "3":
            mask_ip_addresses()
        elif choice == "4":
            print("Đang đóng hệ thống... Tạm biệt!")
            break
        else:
            print("Lựa chọn không hợp lệ, vui lòng chọn từ 1 đến 4.")


# Chạy chương trình
if __name__ == "__main__":
    main_menu()