import time
from pypairing import ZR
from Kairos.crypto.polynomial import get_omega
import logging
from pytest import mark

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def test_operations(iterations=10000):
    # 测试 ZR 上的运算
    logger.info("Testing ZR operations...")
    
    # 生成随机数
    zr_a = ZR.random()
    zr_b = ZR.random()
    
    # 测试加法
    start_time = time.time()
    for _ in range(iterations):
        _ = zr_a + zr_b
    zr_add_time = time.time() - start_time
    logger.info(f"ZR Addition time for {iterations} operations: {zr_add_time:.4f} seconds")
    
    # 测试乘法
    start_time = time.time()
    for _ in range(iterations):
        _ = zr_a * zr_b
    zr_mul_time = time.time() - start_time
    logger.info(f"ZR Multiplication time for {iterations} operations: {zr_mul_time:.4f} seconds")
    
    # 测试 Galois Field 上的运算
    logger.info("\nTesting Galois Field operations...")

    from Kairos.crypto.field import GF
    from Kairos.crypto.elliptic_curve import Subgroup

    field = GF(Subgroup.BLS12_381)
    
    
    # 生成随机数
    gf_a = field.random()
    gf_b = field.random()
    
    # 测试加法
    start_time = time.time()
    for _ in range(iterations):
        _ = gf_a + gf_b
    gf_add_time = time.time() - start_time
    logger.info(f"GF Addition time for {iterations} operations: {gf_add_time:.4f} seconds")
    
    # 测试乘法
    start_time = time.time()
    for _ in range(iterations):
        _ = gf_a * gf_b
    gf_mul_time = time.time() - start_time
    logger.info(f"GF Multiplication time for {iterations} operations: {gf_mul_time:.4f} seconds")
    
    # 输出比较结果
    logger.info("\nPerformance Comparison:")
    logger.info(f"Addition: ZR is {zr_add_time/gf_add_time:.2f}x {'slower' if zr_add_time > gf_add_time else 'faster'} than GF")
    logger.info(f"Multiplication: ZR is {zr_mul_time/gf_mul_time:.2f}x {'slower' if zr_mul_time > gf_mul_time else 'faster'} than GF")

if __name__ == "__main__":
    test_operations()