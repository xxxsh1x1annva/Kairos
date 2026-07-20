import json
import matplotlib.pyplot as plt
import re
import math


def dehumanize_time(timestr):
    if timestr[-3:] == 'mus':
        return float(timestr[0:-4]) / 10 ** 6
    if timestr[-2:] == 'ms':
        return float(timestr[0:-3]) / 10 ** 3


# Larger graph for detailed profiling
# plt.figure(figsize=(17, 3))
axis_label_size = 12
title_size = 12
color1 = "#4169E1"
color2 = "#000080"
color3 = "#228B22"
color4 = "#808000"
color5 = "#E0115F"
color6 = "#DC143C"


tick_fontsize = 12

# Every entry below will have a dict of {batch_multiple, t, mean, orig_batched_stddev, confidence_yerr}

havenpp_batch_hbacss0 = []
havenpp_batch_hbacss2 = []

hbacss0_pcl_all_correct = []
hbacss0_pcl_max_faulty = []

hbacss2_pcl_all_correct = []
hbacss2_pcl_max_faulty = []


# used for drawing with a fixed t and varrying the number of batches
havenpp_fixed_1 = []
havenpp_fixed_2 = []
havenpp_fixed_5 = []
havenpp_fixed_10 = []

# used for drawing the batching time for AMT, BULLETProofs and Hbavss
havenpp_AMT_create = []
havenpp_AMT_verify = []
havenpp_BULLET_create = []
havenpp_BULLET_verify = []
havenpp_hbavss_create = []
havenpp_hbavss_verify = []

with open("CIC2025/Linux-CPython-3.7-64bit/hbacss/real/0094_hbacss2_real.json", "r") as file:
    logdata_hbacss2 = file.read().replace("\n", "")

with open("CIC2025/Linux-CPython-3.7-64bit/hbacss/real/0101_hbaccs0.json", "r") as file:
    logdata_hbacss0 = file.read().replace("\n", "")

with open("CIC2025/Linux-CPython-3.7-64bit/havenpp/0103_havenpp_allparams.json", "r") as file:
    logdata_havenpp= file.read().replace("\n", "")

with open("CIC2025/Linux-CPython-3.7-64bit/havenpp/0107_testhavenpp_increase_batch.json", "r") as file:
    logdata_havenpp_fixed_t = file.read().replace("\n", "")

with open("CIC2025/Linux-CPython-3.7-64bit/havenpp/0114_testhavenpp_batch_proof.json", "r") as file:
    logdata_batching = file.read().replace("\n", "")

logbenchmarks_batching = json.loads(logdata_batching)["benchmarks"]

logbenchmarks_haven_fixed_t = json.loads(logdata_havenpp_fixed_t)["benchmarks"]

logbenchmarks_haven = json.loads(logdata_havenpp)["benchmarks"]
logbenchmarks_hbacss0 = json.loads(logdata_hbacss0)["benchmarks"]
logbenchmarks_hbacss2 = json.loads(logdata_hbacss2)["benchmarks"]

benchmarks = [logbenchmarks_haven, logbenchmarks_hbacss0]
for benchmark in benchmarks:
    for entry in benchmark:
        num_bivariate_poly = entry["params"]["batch_multiple"]
        t = entry["params"]["t"]
        mean = entry["stats"]["mean"]
        per_proof_mean = mean / (num_bivariate_poly * (t+1))
        per_proof_mean *= 1000.0
        per_proof_mean = per_proof_mean/(3*t+1) 
        orig_batched_stddev = entry["stats"]["stddev"]

        entry_data = {"num_bivariate_poly": num_bivariate_poly, "t": t, "mean": mean,
                "per_proof_mean": per_proof_mean, "orig_batched_stddev": orig_batched_stddev}

        if entry["name"].startswith("test_havenpp_BULLET_PROOFS"):
            if num_bivariate_poly == 6:
                havenpp_batch_hbacss0.append(entry_data)
            else:
                havenpp_batch_hbacss2.append(entry_data)


        if entry["name"].startswith("test_hbacss0_pcl_all_correct"):
            hbacss0_pcl_all_correct.append(entry_data)

        if entry["name"].startswith("test_hbacss0_pcl_max_faulty"):
            hbacss0_pcl_max_faulty.append(entry_data)
            

for entry in logbenchmarks_hbacss2:
    # num_bivariate_poly = entry["params"]["batch_multiple"]
    t = entry["params"]["t"]
    mean = entry["stats"]["mean"]
    per_proof_mean = mean / (6*(t+1)*(t+1))
    per_proof_mean *= 1000.0
    per_proof_mean = per_proof_mean/(3*t+1) 
    orig_batched_stddev = entry["stats"]["stddev"]

    entry_data = {"num_bivariate_poly": num_bivariate_poly, "t": t, "mean": mean,
            "per_proof_mean": per_proof_mean, "orig_batched_stddev": orig_batched_stddev}

    if entry["name"].startswith("test_hbacss2_pcl_all_correct"):
        hbacss2_pcl_all_correct.append(entry_data)

    if entry["name"].startswith("test_hbacss2_pcl_max_faulty"):
        hbacss2_pcl_max_faulty.append(entry_data)



for entry in logbenchmarks_haven_fixed_t:
    num_bivariate_poly = entry["params"]["batch_multiple"]
    t = entry["params"]["t"]
    mean = entry["stats"]["mean"]
    per_proof_mean = mean / (num_bivariate_poly * (t+1))
    per_proof_mean *= 1000.0
    per_proof_mean = per_proof_mean/(3*t+1)
    orig_batched_stddev = entry["stats"]["stddev"]

    entry_data = per_proof_mean

    if entry["name"].startswith("test_havenpp_BULLET_PROOFS"):
        if t == 1:
            havenpp_fixed_1.append(entry_data)
        if t == 2:
            havenpp_fixed_2.append(entry_data)
        if t == 5:
            havenpp_fixed_5.append(entry_data)
        if t == 10:
            havenpp_fixed_10.append(entry_data)

for entry in logbenchmarks_batching:
    t = entry["params"]["t"]
    mean = entry["stats"]["mean"]
    per_proof_mean = mean / (3 * (t+1))
    per_proof_mean *= 1000.0
    orig_batched_stddev = entry["stats"]["stddev"]

    entry_data = per_proof_mean

    if entry["name"].startswith("test_batch_verify_our_avss_BULLET_PROOFS"):
        havenpp_BULLET_verify.append(entry_data)
    if entry["name"].startswith("test_batch_verify_our_avss_AMT"):
        havenpp_AMT_verify.append(entry_data)
    if entry["name"].startswith("test_hbacss2_size_benchmark_batch_verify"):
        havenpp_hbavss_verify.append(entry_data)
    if entry["name"].startswith("test_batch_creation_our_avss_AMT"):
        havenpp_AMT_create.append(entry_data)
    if entry["name"].startswith("test_batch_creation_our_avss_BULLET_PROOFS"):
        havenpp_BULLET_create.append(entry_data)
    if entry["name"].startswith("test_hbacss2_size_benchmark_batch_creation"):
        havenpp_hbavss_create.append(entry_data)

def draw_batch_verification():
    # Extract x and y values for each curve
    x_values = [2, 5, 10, 20, 40]
    plt.plot(x_values, havenpp_BULLET_verify, linestyle='-', marker='o', label="haven++ verification with Bulletproofs")
    plt.plot(x_values, havenpp_AMT_verify, linestyle='-', marker='o', label="haven++ verification with AMT")
    plt.plot(x_values, havenpp_hbavss_verify, linestyle='-', marker='o', label="hbavss batch verification")
    # Customize the plot
    plt.xlabel("Number of polynomials being Batched")
    plt.ylabel("Amortized computation per proof(ms)")
    plt.xticks(x_values)
    plt.legend(loc="best")
    plt.xticks(fontsize=tick_fontsize)

    plt.title("Amortized costs per batch verification, when n = 3t+1")
    plt.legend()


    # Show the plot
    plt.grid(True)
    plt.show()
    plt.savefig("gen_graphs/havenpp_batching_verification.png", bbox_inches='tight')
    plt.clf()

draw_batch_verification()

def draw_batch_creation():

    # Extract x and y values for each curve
    x_values = [2, 5, 10, 20, 40]       
    plt.plot(x_values, havenpp_AMT_create, linestyle='-', marker='o', label="haven++ batchproof with AMT")
    plt.plot(x_values, havenpp_BULLET_create, linestyle='-', marker='o', label="haven++ batchproof with Bulletproofs")
    plt.plot(x_values, havenpp_hbavss_create, linestyle='-', marker='o', label="hbavss batchproof")

    # Customize the plot
    plt.xlabel("Number of polynomials being Batched")
    plt.ylabel("Amortized computation per proof(ms)")
    plt.xticks(x_values)
    plt.legend(loc="best")
    plt.xticks(fontsize=tick_fontsize)

    plt.title("Amortized costs per batch creation, when n = 3t+1")
    plt.legend()

    # Show the plot
    plt.grid(True)
    plt.show()
    plt.savefig("gen_graphs/havenpp_batching_creation.png", bbox_inches='tight')
    plt.clf()

draw_batch_creation()

def draw_havenpp_fixed_t():
    print("t=1", havenpp_fixed_1)
    print("t=2", havenpp_fixed_2)
    print("t=5", havenpp_fixed_5)
    print("t=10", havenpp_fixed_10)

    # Extract x and y values for each curve
    x_values = [2, 4, 8, 16, 32, 64]
    plt.plot(x_values, havenpp_fixed_1, linestyle='-', marker='o', label="haven++ n = 4")
    plt.plot(x_values, havenpp_fixed_2, linestyle='-', marker='o', label="haven++ n = 7")
    plt.plot(x_values, havenpp_fixed_5, linestyle='-', marker='o', label="haven++ n = 16")
    plt.plot(x_values, havenpp_fixed_10, linestyle='-', marker='o', label="haven++ n = 31")

    # Customize the plot
    plt.xlabel("Batch Size")
    plt.ylabel("Comp per party per secret shared (ms)")
    plt.xticks(x_values)
    plt.legend(loc="best")
    plt.xticks(fontsize=tick_fontsize)

    plt.title("Amortized costs per secret per party as a function of the number of batches")
    plt.legend()


    # Show the plot
    plt.grid(True)
    plt.show()
    plt.savefig("gen_graphs/havenpp_fixed_t.png", bbox_inches='tight')
    plt.clf()

draw_havenpp_fixed_t()

def draw(file_name, td_n, 
        td_per_proof_mean_havenpp_hbacss0, 
        td_per_secret_mean_hbacss0_correct, 
        td_per_secret_mean_hbacss0_faulty,
        td_per_proof_mean_havenpp_hbacss2, 
        td_per_proof_mean_hbacss2_correct, 
        td_per_proof_mean_hbacss2_faulty
        ):
    plt.clf()
    plt.figure(figsize=(8, 5))
    n = [str(i) for i in td_n]
    n_pos = [i for i, _ in enumerate(n)]

    plt.plot(td_per_secret_mean_hbacss0_faulty, linestyle='-', marker='o',
             color=color4, label="HbACSS0 t faults with batch size = 6")
    plt.plot(td_per_proof_mean_hbacss2_faulty, linestyle='-', marker='o',
             color=color6, label="HbACSS2 t faults with batch size = 6(t+1)")
    plt.plot(td_per_proof_mean_hbacss2_correct, linestyle='-', marker='o',
             color=color5, label="HbACSS2 all correct with batch size = 6(t+1)")
    plt.plot(td_per_secret_mean_hbacss0_correct, linestyle='-', marker='o',
             color=color3, label="HbACSS0 all correct with batch size = 6")
    plt.plot(td_per_proof_mean_havenpp_hbacss0, linestyle='-', marker='o',
             color=color1, label="Haven++ with batch size = 6")
    plt.plot(td_per_proof_mean_havenpp_hbacss2, linestyle='-', marker='o',
             color=color2, label="Haven++ with batch size = 6(t+1)")


    plt.xlabel("n = 3t+1", fontsize=axis_label_size)
    plt.ylabel("Comp per party per secret shared (ms)",
               fontsize=axis_label_size)
    plt.title("Amortized costs per secret per party for Haven++ and HbACSS0 (lower is better)" ,
              fontsize=title_size)
    plt.xticks(n_pos, n)
    plt.legend(loc="best")
    plt.xticks(fontsize=tick_fontsize)
    plt.yticks(fontsize=tick_fontsize)
    plt.ylim(0)
    plt.savefig("gen_graphs/" + file_name + ".png",
                bbox_inches='tight')
    plt.savefig("gen_graphs/" + file_name + ".pdf",
                bbox_inches='tight')

havenpp_hbacss0_points = []
hbacss0_correct_points = []
hbacss0_faulty_points = []

havenpp_hbacss2_points = []
hbacss2_correct_points = []
hbacss2_faulty_points = []


for i in havenpp_batch_hbacss0:
    havenpp_hbacss0_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))

for i in havenpp_batch_hbacss2:
    havenpp_hbacss2_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))


for i in hbacss0_pcl_all_correct:
    hbacss0_correct_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))

for i in hbacss0_pcl_max_faulty:
    hbacss0_faulty_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))


for i in hbacss2_pcl_all_correct:
    hbacss2_correct_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))

for i in hbacss2_pcl_max_faulty:
    hbacss2_faulty_points.append(
        (i['per_proof_mean'], i['t'], i['num_bivariate_poly']))
 
        
# Sorting
havenpp_hbacss0_points = sorted(havenpp_hbacss0_points, key=lambda x: x[1])
hbacss0_correct_points = sorted(hbacss0_correct_points, key=lambda x: x[1])
hbacss0_faulty_points = sorted(hbacss0_faulty_points, key=lambda x: x[1])

havenpp_hbacss2_points = sorted(havenpp_hbacss2_points, key=lambda x: x[1])
hbacss2_correct_points = sorted(hbacss2_correct_points, key=lambda x: x[1])
hbacss2_faulty_points = sorted(hbacss2_faulty_points, key=lambda x: x[1])


td_per_proof_mean_havenpp_hbacss0 = [i[0] for i in havenpp_hbacss0_points]
td_per_proof_mean_hbacss0_correct = [i[0] for i in hbacss0_correct_points]
td_per_proof_mean_hbacss0_faulty = [i[0] for i in hbacss0_faulty_points]

td_per_proof_mean_havenpp_hbacss2 = [i[0] for i in havenpp_hbacss2_points]
td_per_proof_mean_hbacss2_correct = [i[0] for i in hbacss2_correct_points]
td_per_proof_mean_hbacss2_faulty = [i[0] for i in hbacss2_faulty_points]

td_n = [i[1]*3+1 for i in havenpp_hbacss0_points]

print("n", td_n)
print("havenpp", td_per_proof_mean_havenpp_hbacss0)
print("hbaccs0 correct", td_per_proof_mean_hbacss0_correct)
print("hbaccs0 max faulty", td_per_proof_mean_hbacss0_faulty)


print("havenpp", td_per_proof_mean_havenpp_hbacss2)
print("hbaccs2 correct", td_per_proof_mean_hbacss2_correct)
print("hbaccs2 max faulty", td_per_proof_mean_hbacss2_faulty)


draw("Haven++ vs HbACCS", td_n,
                    td_per_proof_mean_havenpp_hbacss0, td_per_proof_mean_hbacss0_correct, td_per_proof_mean_hbacss0_faulty, td_per_proof_mean_havenpp_hbacss2, td_per_proof_mean_hbacss2_correct, td_per_proof_mean_hbacss2_faulty)
