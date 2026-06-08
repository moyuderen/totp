import hmac, hashlib, struct, time, base64, sys


def generate_totp(secret_base32):
    key = base64.b32decode(secret_base32, casefold=True)
    t = int(time.time()) // 30
    msg = struct.pack(">Q", t)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset+4])[0] & 0x7FFFFFFF
    return str(code % 1000000).zfill(6)


def get_countdown():
    return 30 - (int(time.time()) % 30)


def main():
    if len(sys.argv) > 1:
        secret = sys.argv[1]
    else:
        secret = input("输入 Base32 密钥: ")

    secret = secret.strip().upper()

    try:
        base64.b32decode(secret, casefold=True)
    except Exception:
        print("错误: 无效的 Base32 密钥")
        sys.exit(1)

    code = generate_totp(secret)
    countdown = get_countdown()
    print(f"验证码: {code[:3]} {code[3:]}")
    print(f"剩余: {countdown}s")


if __name__ == "__main__":
    main()
