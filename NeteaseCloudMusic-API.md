# 网易云音乐API分析
### 加密方式
主要参考了这篇[博客](https://www.jianshu.com/p/5379d35ed646)。

网易云音乐请求基本为post，且对请求数据加了密，加密后的数据为params和encSecKey，前者为加密后的内容，后者为加密密钥。

![params](https://raw.githubusercontent.com/Bowenduan/BowenMusic/master/demo/post.jpg)

在js源码中查找encSecKey，可找到如下源码：
```js
function a(a) {
        var d, e, b = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", c = "";
        for (d = 0; a > d; d += 1)
            e = Math.random() * b.length,
            e = Math.floor(e),
            c += b.charAt(e);
        return c
    }
    function b(a, b) {
        var c = CryptoJS.enc.Utf8.parse(b)
          , d = CryptoJS.enc.Utf8.parse("0102030405060708")
          , e = CryptoJS.enc.Utf8.parse(a)
          , f = CryptoJS.AES.encrypt(e, c, {
            iv: d,
            mode: CryptoJS.mode.CBC
        });
        return f.toString()
    }
    function c(a, b, c) {
        var d, e;
        return setMaxDigits(131),
        d = new RSAKeyPair(b,"",c),
        e = encryptedString(d, a)
    }
    function d(d, e, f, g) {
        var h = {}
          , i = a(16);
        return h.encText = b(d, g),
        h.encText = b(h.encText, i),
        h.encSecKey = c(i, e, f),
        h
    }
    function e(a, b, d, e) {
        var f = {};
        return f.encText = c(a + e, b, d),
        f
    }
    window.asrsea = d,
    window.ecnonasr = e
```
其中函数d的返回值即params和sencSecKey，函数d的参数d为请求数据，e,f,g均为常数。继续研究函数a,b,c其实可以发现加密策略是使用**AES加密请求数据，然后用RSA加密AES密钥**。
### Python 实现
用python实现该加密过程如下：
```python
class NeteaseCloudMusicAPI():

    def __init__(self):
        self.base_url = 'http://music.163.com/'
        self.header={
            'Accept': '*/*',
            'Accept-Language': 'zh-CN,en-US;q=0.7,en;q=0.3',
            'Connection': 'keep-alive',
            'Content-Type': 'application/x-www-form-urlencoded',
            'Host': 'music.163.com',
            'Referer': 'https://music.163.com',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/70.0.3538.110 Safari/537.36'
        }

        # constant for cipher
        self.modulus = '00e0b509f6259df8642dbc35662901477df22677ec152b5ff68ace615bb7b725152b3ab17a876aea8a5aa76d2e417629ec4ee341f56135fccf695280104e0312ecbda92557c93870114af6c9d05c4f7f0c3685b7a46bee255932575cce10b424d813cfe4875d3e82047b97ddef52741d546b8e289dc6935b3ece0462db0a22b8e7'
        self.nonce = b'0CoJUm6Qyw8W8jud'
        self.pubKey = '010001'

    def _create_secret_key(self, size):
        ''' reimplement of function a
        Generate random string
        '''
        return binascii.hexlify(os.urandom(size))[:16]

    def _aes_encrypt(self, text, secKey):
        pad = 16 - len(text.encode()) % 16
        text = text + pad * chr(pad)
        encryptor = AES.new(secKey, AES.MODE_CBC, '0102030405060708'.encode('utf8'))
        ciphertext = encryptor.encrypt(text.encode('utf8'))
        ciphertext = base64.b64encode(ciphertext).decode('utf8')
        return ciphertext

    def _rsa_encrypt(self, text, pubKey, modulus):
        text = text[::-1]
        rs = int(bytes.hex(text), 16) ** int(pubKey, 16) % int(modulus, 16)
        return format(rs, 'x').zfill(256)
    
    def _encrypted_request(self, text):
        text = json.dumps(text)
        secKey = self._create_secret_key(16)
        encText = self._aes_encrypt(self._aes_encrypt(text, self.nonce), secKey)
        encSecKey = self._rsa_encrypt(secKey, self.pubKey, self.modulus)
        return  {
            'params': encText,
            'encSecKey': encSecKey
        }
```
### 遇到的问题
```python 
from Crypto.Cipher import AES
```
报错说无法```import _AES ```，原因是Crypto只支持32位，需要安装[pycryptodome](https://github.com/Legrandin/pycryptodome)，建议使用`pip install pycryptodomex`安装，然后
```python
from Cryptodome.Cipher import AES
```

### 搜索功能（歌手、专辑等）
```python
    # Defined in NeteaseCloudMusicAPI()
    def search(self, keyword, type, offset=0, limit=30):
        '''
        keyword - 关键词，如'烟火里的尘埃'
        type - 
            1: 单曲     10: 专辑   100: 歌手    1000: 歌单 
            1002: 用户  1004: MV   1006: 歌词   1009: 电台
        '''
        url = self.base_url + 'weapi/cloudsearch/get/web?csrf_token='
        req = {
            's': keyword, 
            'type': type, 
            'offset': offset, 
            'total':'true', 
            'limit': limit
        }
        response = requests.post(url, data=self._encrypted_request(req), headers=self.header)
        result = json.loads(response.text)
```
`result['result']['song']`中包含歌名 `['name']`、歌曲id `['id']`、歌手 `['ar']`、专辑 `['al']['name']`.

### 获得歌曲url
```python
    # Defined in NeteaseCloudMusicAPI()
    def get_url(self, song_id, br=128000):
        url = self.base_url + 'weapi/song/enhance/player/url?csrf_token='
        req = {
            'ids': [song_id],
            'br': br
        }
        response = requests.post(url, data=self._encrypted_request(req), headers=self.header)
        result = json.loads(response.text)

        print(result)
```
`result['data']` 中包含歌曲url `['url']`