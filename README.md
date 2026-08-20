

# Py3QQTEA
Tencent QQ TEA encrypt and decrypt in python 3.       腾讯QQ消息加解密算法的python 3实现。

最近做项目遇到一家给烟草公司做银行接口的公司海晟信息使用了QQ消息的加解密算法，对方提供了JAVA实现，详见（加解密1.ZIP）。由于本人习惯玩python，就想上网搜一个现成的python3实现，结果要么是不行，要么就是基于python2的。故本人根据python2的改造了一个可以用于python3的，希望能帮助到大家。

加解密1.ZIP  --------------  公司提供的java实现

CryptEncryptor.jar  ------  用公司提供的java打包出来的jar报，用于python3直接调用java实现测试有效性用

QQTEA.py  ----------------  python3的实现代码（使用前需设置全局变量 secret_key，至少16字节）
