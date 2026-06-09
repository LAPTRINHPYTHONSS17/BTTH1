raw_logs = []
processed_logs = []


def clean_log_data():
    global raw_logs
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

    if not user_input.strip():
        print("Dữ liệu nhập vào trống!")
        return
        
    trash_chars = "!@#$"
    mapping_table = str.maketrans("", "", trash_chars)

    cleaned_string = user_input.translate(mapping_table)
    raw_logs = [log.strip() for log in cleaned_string.split(";") if log.strip()]

    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def filter_warning_logs():
    global raw_logs, processed_logs
    print("\n--- LỌC CẢNH BÁO ---")

    if not raw_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return
    processed_logs = [
        log
        for log in raw_logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]
    if processed_logs:
        print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")
    else:
        print("Không tìm thấy cảnh báo nguy hiểm (ERROR/CRITICAL) nào.")


def mask_ip_addresses():
    global processed_logs
    print("\n--- MÃ HÓA IP ---")
    if not processed_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1 và 2.")
        return []

    masked_report = []

    for log in processed_logs:
        words = log.split()
        new_words = []
        for word in words:
            if "." in word and word.count(".") == 3:
                ip_parts = word.split(".")
                ip_parts[2] = "*"
                ip_parts[3] = "*"
                masked_ip = ".".join(ip_parts)
                new_words.append(masked_ip)
            else:
                new_words.append(word)
        masked_report.append(" ".join(new_words))
        
    print("Báo cáo log an toàn:")
    for index, log in enumerate(masked_report, start=1):
        print(f"{index}. {log}")

    return masked_report


def main_menu():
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
if __name__ == "__main__":
    main_menu()
