import random
from phe import paillier
from phe.paillier import PaillierPublicKey, PaillierPrivateKey
from Crypto.Util import number
import math
import json
import os


def generate_prime_with_seed(seed, bits):
    """
    使用固定种子生成素数
    """
    random.seed(seed)
    
    def seeded_bytes(n):
        """生成确定性的随机字节"""
        return bytes(random.getrandbits(8) for _ in range(n))
    
    while True:
        # 生成随机数
        candidate = number.bytes_to_long(seeded_bytes(bits // 8))
        # 确保数字有正确的位数
        candidate |= (1 << (bits-1)) | 1
        # 检查是否为素数
        if number.isPrime(candidate, 1e-6):
            return candidate

def generate_paillier_keypair_with_seed(seed, n_length=2048):
    """
    使用固定种子生成 Paillier 密钥对
    """
    # 生成两个大素数
    p = generate_prime_with_seed(seed, n_length // 2)
    q = generate_prime_with_seed(seed + 1, n_length // 2)

    # p = 154735747681537012773376776149024150077421142687406115191299926659690548059689291702085760040318228066381102244971179758424304060583606947046021624401705782951931148569739802445409612675092489174399370973847448299189911349968317837635727151428022099785097508967245954176949935025344093346308719545841375178629
    # q = 170693998225068129467797572153440366354038953432330374922087892184397302205168688745170195857967646212206978285129802940135847696887402601567705076605951835803669789555838267274982588495170257191749834358418822984778906456523145890094217436713846020765008777350531485011100349603712680478130072497384109469707
    
    n = p * q
    
    # 创建公钥
    public_key = PaillierPublicKey(n)
    
    # 创建私钥
    private_key = PaillierPrivateKey(public_key, p, q)

    print(public_key, private_key)
    
    return public_key, private_key

def load_keys_from_config(config_file):
    """
    从配置文件加载 Paillier 密钥
    返回格式与 paillier.generate_paillier_keypair() 相同
    """
    with open(config_file, 'r') as f:
        config = json.load(f)
    
    # 读取所有节点的公钥
    public_keys = {}
    for node_id, key_data in config['public_keys'].items():
        # 将字符串转换回整数
        n = int(key_data['n'])
        # 创建 PaillierPublicKey 对象
        public_keys[int(node_id)] = PaillierPublicKey(n)
    
    # 读取本节点的私钥
    if 'private_key' in config:
        my_id = config['my_id']
        p = int(config['private_key']['p'])
        q = int(config['private_key']['q'])
        
        public_key = public_keys[my_id]
        private_key = PaillierPrivateKey(public_key, p, q)
    else:
        private_key = None
    
    # 返回本节点的密钥对和所有节点的公钥字典
    return public_keys[config['my_id']], private_key, public_keys

def test_deterministic_keys():
    """
    测试确定性密钥生成
    """
    # 使用相同的种子生成两对密钥
    seed = 12344
    pub1, priv1 = generate_paillier_keypair_with_seed(seed)
    pub2, priv2 = generate_paillier_keypair_with_seed(seed)
    
    # 验证密钥是否相同
    assert pub1.n == pub2.n, "Public keys should be identical"
    
    # 测试加密和解密
    message = 123
    encrypted = pub1.encrypt(message)
    decrypted = priv2.decrypt(encrypted)  # 使用第二对密钥解密
    assert message == decrypted, "Encryption/decryption failed"
    
    print("Deterministic key generation test passed!")

def test_key_serialization():
    """
    测试密钥的序列化和反序列化
    """
    # 生成一对密钥
    seed = 12344
    pub, priv = generate_paillier_keypair_with_seed(seed)
    
    # 创建配置数据
    config = {
        "N": 4,
        "t": 1,
        "k": 1,
        "my_id": 0,
        "public_keys": {
            "0": {"n": str(pub.n)}
        },
        "private_key": {
            "p": str(priv.p),
            "q": str(priv.q)
        }
    }
    
    # 保存到文件
    with open("test_config.json", "w") as f:
        json.dump(config, f, indent=2)
    
    # 从文件加载密钥
    loaded_pub, loaded_priv, all_pubs = load_keys_from_config("test_config.json")
    
    # 验证密钥是否正确加载
    assert loaded_pub.n == pub.n, "Public key not loaded correctly"
    
    # 测试加密和解密
    message = 123
    encrypted = loaded_pub.encrypt(message)
    decrypted = loaded_priv.decrypt(encrypted)
    assert message == decrypted, "Encryption/decryption with loaded keys failed"
    
    print("Key serialization test passed!")

if __name__ == "__main__":
    # 运行测试
    test_deterministic_keys()
    test_key_serialization()
