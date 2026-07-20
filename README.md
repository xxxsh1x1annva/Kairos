<p align="center">
  <img src="assets/Kairos_logo.png" alt="Logo" width="200"/>
</p>

# Kairos: Efficient High-Threshold Asynchronous Distributed Key Generation from Lightweight Cryptography

We present Kairos, a concretely and asymptotically efficient ADKG protocol. For efficiency, Kairos generates dLog-based public-private key sharings from the lightweight hash-based ACSS, with an asymptotically optimal, quadratic per-key communication. For secrecy, Kairos tolerates up to $f$ malicious nodes among $n=3f+1$ parties, while providing the first homomorphic-commitment-free construction that derive unbiased public keys shares with a high reconstruction threshold of $t\geq f$.

## 🍀Kairos Implementation Overview
In this repository, we implement LT-Kairos, Kairos, Kairos-based high-threshold ADPSS with GoSSamer[1]

Our code is built on top of open-source implementations, including:
- <https://github.com/sourav1547/adkg>
- <https://github.com/sourav1547/htadkg>
- <https://github.com/tyurek/hbACSS>
- <https://github.com/tyurek/dpss>
- <https://github.com/nicolas3355/AMPC>


## 🕹️ Environment Setup


### Required tools
1. Install `docker`.

2. Install `docker-compose`.
   
### Docker initiate
1. The image will need to be built  (this will likely take a while). Inside the root folder run ```$ docker-compose build adkg```

2. Start a docker image by running ```$ docker-compose run --rm adkg bash ```

## 🕹️ Local Evaluations

Start the instances using the following command:

### 💥  Asynchronous Distributed Key Generation (threshold t=f)
| Protocol | cmd |
|-----|-----|
| LT-Kairos | ```sh scripts/dkg/launch-tmuxlocal.sh scripts/dkg/Kairos-tutorial.py [node_num] [batch_size] LT-Kairos 0```| 
| LT-Kairos (fault) | ```sh scripts/dkg/launch-tmuxlocal.sh scripts/dkg/Kairos-passive-tutorial.py [node_num] [batch_size] LT-Kairos-passive 0```| 


### 💥  Asynchronous Distributed Key Generation (threshold t=2f)
| Protocol | cmd |
|-----|-----|
| Kairos | ```sh scripts/dkg_ht/launch-tmuxlocal.sh scripts/dkg_ht/Kairos-tutorial.py [node_num] [batch_size] Kairos 0```| 
| Kairos (passive) | ```sh scripts/dkg_ht/launch-tmuxlocal.sh scripts/dkg_ht/Kairos-tutorial-passive.py [node_num] [batch_size] Kairos-passive 0```| 

### 💫 Asynchronous Dynamic Proactive Secret Sharing
| Protocol | cmd |
|-----|-----|
| Kairos | ```sh scripts/dpss/launch-tmuxlocal.sh scripts/dpss/Kairos_dpss_ht-tutorial.py [node_num] [batch_size] Kairos-dpss 0```|

For this basic test, by default our artifact supports 4, 7, 16, and 31 nodes. To evaluate with an arbitrary `node_num`, first, generate the corresponding configuration files using `gen_config.py`. We recommend testing under 4 nodes with a batch size of 32 for quicker results.

## 🕹️ Distributed Deployment on AWS

Please refer to ```aws/README.md``` for more information.

## 🍀 Reference
[1] Xing, Xinxin, et al. "GoSSamer: Lightweight and Linear-Communication Asynchronous (Dynamic Proactive) Secret Sharing and the Applications." Cryptology ePrint Archive (2025).

[2] Bacho, Renas, et al. "Harts: High-threshold, adaptively secure, and robust threshold schnorr signatures." International Conference on the Theory and Application of Cryptology and Information Security. Singapore: Springer Nature Singapore, 2024.

[3] Das, Sourav, et al. "Practical asynchronous high-threshold distributed key generation and distributed polynomial sampling." 32nd USENIX Security Symposium (USENIX Security 23). 2023.

[4] Das, Sourav, et al. "Practical asynchronous distributed key generation." 2022 IEEE Symposium on Security and Privacy (SP). IEEE, 2022.

[5] Yurek, Thomas, et al. "Long live the honey badger: Robust asynchronous {DPSS} and its applications." 32nd USENIX Security Symposium (USENIX Security 23). 2023.

[6] Yurek, Thomas, et al. "hbACSS: How to Robustly Share Many Secrets." 29th Annual Network and Distributed System Security Symposium, NDSS 2022. The Internet Society, 2022.


