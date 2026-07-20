"""
Module for ``adkg``'s configuration.

This module can be used to:

* define default configuration settings
* load a configuration
* validate a comfiguration

Sample config can be found at: conf/sample.ini
"""

from argparse import ArgumentParser
import json
from Kairos.crypto.reed_solomon import Algorithm as RSAlgorithm


class NodeDetails(object):
    def __init__(self, ip, port):
        self.ip = ip
        self.port = port


class ConfigVars(object):
    Reconstruction = "reconstruction"


class ReconstructionConfig(object):
    def __init__(self, induce_faults, decoding_algorithm):
        self.induce_faults = induce_faults
        self.decoding_algorithm = decoding_algorithm

    @classmethod
    def default(cls):
        return cls(induce_faults=False, decoding_algorithm=RSAlgorithm.GAO)

    @classmethod
    def from_json(cls, json_config):
        res = cls.default()
        if "induce_faults" in json_config:
            res.induce_faults = json_config["induce_faults"]

        decoding_algorithms = [RSAlgorithm.WELCH_BERLEKAMP, RSAlgorithm.GAO]
        if "decoding_algorithm" in json_config:
            decoding_algorithm = json_config["decoding_algorithm"]
            assert (
                decoding_algorithm in decoding_algorithms
            ), f"decoding_algorithm must be in {decoding_algorithms}"
            res.decoding_algorithm = json_config["decoding_algorithm"]

        return res


class HbmpcConfig(object):
    N = None
    t = None
    k = None
    my_id = None
    peers = None
    skip_preprocessing = False
    extras = None
    reconstruction = None
    time = None
    field = None
    omega = None
    dealer_id = None
    batch_size = None
    fault_flag = False

    @staticmethod
    def load_config():
        parser = ArgumentParser(description="Runs an HBMPC program.")

        parser.add_argument(
            "-b",
            type=int,
            dest="batch_size",
            help="batch size",
        )

        parser.add_argument(
            "-fault",
            type=int,
            dest="fault_flag",
            help="fault flag",
        )
        
        parser.add_argument(
            "-d",
            "--distributed",
            dest="is_dist",
            action="store_true",
            help="Indicates that the program is being run in a distributed setting. \
                This will validate all `default` and `required` parameters.",
        )

        parser.add_argument(
            "-f",
            "--config-file",
            type=str,
            dest="config_file_path",
            help="Path from where to load the HBMPC config file.",
        )

        parser.add_argument(
            "-time",
            type=int,
            dest="time",
            help="Stores the start time of the experiment.",
        )

        

        args = parser.parse_args()

        if args.is_dist:
            config = json.load(open(args.config_file_path))
            
            HbmpcConfig.N = config["N"]
            HbmpcConfig.t = config["t"]
            HbmpcConfig.k = config["k"]
            HbmpcConfig.my_id = config["my_id"]
            HbmpcConfig.peers = {
                peerid: NodeDetails(addrinfo.split(":")[0], int(addrinfo.split(":")[1]))
                for peerid, addrinfo in enumerate(config["peers"])
            }
            
            HbmpcConfig.time = args.time

            def galois_field():
                from Kairos.crypto.field import GF
                from Kairos.crypto.elliptic_curve import Subgroup

                return GF(Subgroup.BLS12_381)
            HbmpcConfig.field = galois_field()

            def get_omega(field, t):
                from Kairos.crypto.polynomial import get_omega
                return get_omega(field, t)
            HbmpcConfig.omega = get_omega(HbmpcConfig.field, 2)
            HbmpcConfig.dealer_id = 0
            HbmpcConfig.batch_size = args.batch_size
            HbmpcConfig.fault_flag = False if args.fault_flag == 0 else True
            print(HbmpcConfig.fault_flag)
            if "skip_preprocessing" in config:
                HbmpcConfig.skip_preprocessing = config["skip_preprocessing"]
            if "extra" in config:
                HbmpcConfig.extras = config["extra"]

            reconstruction_data = {}
            if "reconstruction" in config:
                reconstruction_data = config["reconstruction"]

            HbmpcConfig.reconstruction = ReconstructionConfig.from_json(
                reconstruction_data
            )

            # Ensure the required values are set before this method terminates
            assert HbmpcConfig.my_id is not None, "Node Id: missing"
            assert HbmpcConfig.N is not None, "N: missing"
            assert HbmpcConfig.t is not None, "t: missing"
            assert HbmpcConfig.k is not None, "k: missing"
            assert HbmpcConfig.peers is not None, "peers: missing"
            assert HbmpcConfig.time is not None, "time: missing"
            assert HbmpcConfig.field is not None, "field: missing"
            assert HbmpcConfig.omega is not None, "omega: missing"
            assert HbmpcConfig.dealer_id is not None, "dealer_id: missing"
            assert HbmpcConfig.batch_size is not None, "batch_size: missing"
            assert HbmpcConfig.fault_flag is not None, "fault_flag: missing"