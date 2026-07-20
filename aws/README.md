


<p align="center">
  <img src="../assets/Kairos_logo.png" alt="Logo" width="200"/>
</p>



## 🕹️ Environment Setup


### Required tools on AWS instances
1. Install `docker`.

2. Install `docker-compose`.

### Configuration

1. Scan the IP of AWS instances, and G=generate the configuration files with appropriate parameters.
    - For low-threshold ADKG, run `python config_ltdkg.py`
    - For high-threshold ADKG, run `python config_dkg.py`
    - For high-threshold ADPSS, run `python config_adpss.py`

2. Update the configuration files in AWS instances. 
    - For low-threshold ADKG, run `bash aws-pre_ltdkg.txt`
    - For high-threshold ADKG, run `bash aws-pre_dkg.txt` 
    - For high-threshold ADPSS, run `bash aws-pre_dpss.txt` 


## 🕹️ Running tests

Run tests using the following command:

### 💥  Asynchronous Distributed Key Generation (threshold t=f)
| Protocol | cmd |
|-----|-----|
| LT-Kairos | ```bash aws_run_ltdkg.txt scripts/dkg/Kairos-tutorial.py [node_num] [batch_size] LT-Kairos 0```| 
| LT-Kairos (fault) | ```bash aws_run_ltdkg.txt scripts/dkg/Kairos-passive-tutorial.py [node_num] [batch_size] LT-Kairos-passive 0```|  

### 💥  Asynchronous Distributed Key Generation (threshold t=2f)
| Protocol | cmd |
|-----|-----|
| Kairos | ```bash aws_run_dkg.txt scripts/dkg_ht/Kairos-tutorial.py [node_num] [batch_size] Kairos 0```| 
| Kairos (passive) | ```bash aws_run_dkg.txt scripts/dkg_ht/Kairos-tutorial-passive.py [node_num] [batch_size] Kairos-passive 0```| 

### 💫 Asynchronous Dynamic Proactive Secret Sharing
| Protocol | cmd |
|-----|-----|
| Kairos | ```bash aws_run_dpss.txt scripts/dpss/Kairos_dpss_ht-tutorial.py [node_num] [batch_size] Kairos-dpss 0```|



## 🕹️ Logs collection


### 💥  Asynchronous Distributed Key Generation 
| Protocol | cmd |
|-----|-----|
| LT-Kairos | ```bash aws-post_dkg.txt [node_num] [batch_size] LT-Kairos 0```| 
| LT-Kairos (fault) | ```bash aws-post_dkg.txt [node_num] [batch_size] LT-Kairos-passive 0```| 
| Kairos | ```bash aws-post_dkg.txt [node_num] [batch_size] Kairos 0```| 
| Kairos (passive) | ```bash aws-post_dkg.txt [node_num] [batch_size] Kairos-passive 0```| 

### 💫 Asynchronous Dynamic Proactive Secret Sharing
| Protocol | cmd |
|-----|-----|
| Kairos | ```bash aws-post_dpss.txt [node_num] [batch_size] Kairos-dpss 0```|


