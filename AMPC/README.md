# Running and Benchmarking Haven++

## Setup

First, `docker-compose` will need to be installed if it has not been previously:

1. Install `Docker`. (For Linux, see [Manage Docker as a Non-Root User](https://docs.docker.com/engine/install/linux-postinstall/) to run `docker` without `sudo`.)

2. Install `docker-compose`.

Next, the image will need to be built (this will likely take a while):
```
$ docker compose build honeybadgermpc
```

## Running Benchmarks and Generating Data Points for Haven++ and hbACSS

You need to start a shell session in a container. The first run will take longer if the Docker image hasn't already been built:
```
$ docker-compose run --rm honeybadgermpc bash
```

Edit `benchmark/havenpp/params.py` to choose your own parameters or uncomment the ones used for the paper.

Then, to run our benchmarks, you can use:
```
$ pytest --benchmark-save=havenpp --benchmark-min-rounds=3 --benchmark-warmup-iterations=0 benchmark/havenpp/test_benchmark_havenpp.py
$ pytest --benchmark-save=havenpp_batch_proof --benchmark-min-rounds=3 --benchmark-warmup-iterations=0 benchmark/havenpp/test_benchmark_haven_batch_proofs.py
$ pytest --benchmark-save=test_benchmark_hbacss2_real_pcl --benchmark-min-rounds=3 --benchmark-warmup-iterations=0 benchmark/havenpp/test_benchmark_hbacss2_real_pcl.py
$ pytest --benchmark-save=hbaccs0 --benchmark-min-rounds=3 --benchmark-warmup-iterations=0 benchmark/havenpp/test_benchmark_hbavss_loglin.py
```

**Note:** The benchmarks for hbACSS2 may crash if your machine does not have sufficient memory. If so, try editing the parameters to choose smaller inputs.

## Generating Graphs

We've included the benchmarks that were used in our paper in the [CIC2025](../CIC2025) folder. Within `CIC2025`, there are two directories: `havenpp` and `hbacss`. The results for our benchmarks are in the `havenpp` directory, while the results of running hbACSS are in the `hbacss` directory. The `hbacss` directory also contains benchmarks for running the protocol with dummy polynomial commitments or real polynomial commitments. The results with real polynomial commitments are in the `real` directory, and those with dummy commitments are in the `dummy` directory.

Calling the following script will generate graphs from the `CIC2025` benchmarks folder and place them in the `gen_graphs` folder:
```
$ python gengraphs.py
```


