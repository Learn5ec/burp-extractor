import xml.etree.ElementTree as ET
import base64
import os
import sys

INPUT_FILE = "burp.xml"
OUTPUT_ROOT = "output"


def get_unique_folder_path(base_path):
    """
    If base_path exists, append -1, -2, ... until unique.
    """
    if not os.path.exists(base_path):
        return base_path

    counter = 1
    while True:
        new_path = f"{base_path}-{counter}"
        if not os.path.exists(new_path):
            return new_path
        counter += 1


def main():
    if not os.path.isfile(INPUT_FILE):
        print(f"[!] Input file '{INPUT_FILE}' not found in script directory.")
        sys.exit(1)

    tree = ET.parse(INPUT_FILE)
    root = tree.getroot()

    items = root.findall(".//item")
    if not items:
        print("[!] No <item> entries found in burp.xml")
        sys.exit(1)

    # Extract host (first valid host found)
    host = None
    for item in items:
        host_text = item.findtext("host")
        if host_text:
            host = host_text.strip()
            break

    if not host:
        print("[!] Unable to determine host from XML.")
        sys.exit(1)

    os.makedirs(OUTPUT_ROOT, exist_ok=True)

    host_folder_base = os.path.join(OUTPUT_ROOT, host)
    host_folder = get_unique_folder_path(host_folder_base)

    requests_dir = os.path.join(host_folder, "requests")
    responses_dir = os.path.join(host_folder, "responses")

    os.makedirs(requests_dir, exist_ok=True)
    os.makedirs(responses_dir, exist_ok=True)

    saved_count = 0

    for index, item in enumerate(items, start=1):
        req_b64 = item.findtext("request")
        res_b64 = item.findtext("response")

        if not req_b64 or not res_b64:
            continue

        try:
            request_data = base64.b64decode(req_b64)
            response_data = base64.b64decode(res_b64)
        except Exception as e:
            print(f"[!] Base64 decode failed at item {index}: {e}")
            continue

        req_path = os.path.join(requests_dir, f"request_{index}.txt")
        res_path = os.path.join(responses_dir, f"response_{index}.txt")

        with open(req_path, "wb") as req_file:
            req_file.write(request_data)

        with open(res_path, "wb") as res_file:
            res_file.write(response_data)

        saved_count += 1

    print(f"[+] Host identified      : {host}")
    print(f"[+] Output directory     : {host_folder}")
    print(f"[+] Request/Response sets saved : {saved_count}")


if __name__ == "__main__":
    main()
