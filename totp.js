/**
 * TOTP 验证码生成器
 * 基于 RFC 6238，使用 HMAC-SHA1
 * 依赖: jsSHA (全局变量)
 */
var TOTP = (function() {

    var base32chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    function base32tohex(base32) {
        var bits = "", hex = "";
        for (var i = 0; i < base32.length; i++) {
            var val = base32chars.indexOf(base32.charAt(i).toUpperCase());
            if (val < 0) continue;
            bits += leftpad(val.toString(2), 5, '0');
        }
        for (i = 0; i + 4 <= bits.length; i += 4) {
            hex += parseInt(bits.substr(i, 4), 2).toString(16);
        }
        return hex;
    }

    function leftpad(str, len, pad) {
        if (len + 1 >= str.length) {
            str = new Array(len + 1 - str.length).join(pad) + str;
        }
        return str;
    }

    function dec2hex(s) {
        return (s < 15.5 ? '0' : '') + Math.round(s).toString(16);
    }

    function hex2dec(s) {
        return parseInt(s, 16);
    }

    /**
     * 生成 TOTP 验证码
     * @param {string} secret - Base32 编码的密钥
     * @param {number} [epoch] - Unix 时间戳(秒)，默认使用当前时间
     * @returns {string|null} 6位验证码，失败返回 null
     */
    function generate(secret, epoch) {
        var key = base32tohex(secret);
        if (key.length % 2 !== 0) key += '0';

        if (typeof epoch === 'undefined') {
            epoch = Math.floor(Date.now() / 1000);
        }

        var time = leftpad(dec2hex(Math.floor(epoch / 30)), 16, '0');

        var hmacObj = new jsSHA("SHA-1", "HEX");
        hmacObj.setHMACKey(key, "HEX");
        hmacObj.update(time);
        var hmac = hmacObj.getHMAC("HEX");

        if (!hmac) return null;

        var offset = hex2dec(hmac.substring(hmac.length - 1));
        var otp = (hex2dec(hmac.substr(offset * 2, 8)) & hex2dec('7fffffff')) + '';
        return otp.substr(otp.length - 6, 6);
    }

    /**
     * 获取当前 30 秒周期内的剩余秒数
     * @param {number} [epoch] - Unix 时间戳(秒)
     * @returns {number} 1-30
     */
    function countdown(epoch) {
        if (typeof epoch === 'undefined') {
            epoch = Math.floor(Date.now() / 1000);
        }
        return 30 - (epoch % 30);
    }

    return {
        generate: generate,
        countdown: countdown
    };

})();
