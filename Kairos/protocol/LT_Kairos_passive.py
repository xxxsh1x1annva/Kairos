import numpy as np
from Kairos.util.misc import print_exception_callback
from Kairos.crypto.polynomial import polynomials_over
from Kairos.util.poly_misc import interpolate_g1_at_x
from Kairos.util.misc import wrap_send, subscribe_recv
import asyncio
from Kairos.util.serializer import serialize as dumps, deserialize as loads

import hashlib, time
from math import ceil
import logging
from Kairos.util.bitmap import Bitmap
from Kairos.protocol.GoSSamer.GoSSamer_acss_rust import Gossamer_acss, BadDealer

from Kairos.crypto.polynomial import EvalPoint, polynomials_over, get_omega
from Kairos.crypto.elliptic_curve import Subgroup
from Kairos.crypto.field import GF
from adkg.exceptions import adkgError
from Kairos.crypto.robust_reconstruction import robust_reconstruct
from Kairos.distribute.tylerba import tylerba
from Kairos.distribute.optqrbc import optqrbc

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

class ADKGMsgType:
    ACSS = "A"
    RBC = "R"
    ABA = "B"
    vi = "V"
    KEY = "K"
    
class CP:
    def __init__(self, g, h, ZR):
        self.g  = g
        self.h = h
        self.ZR = ZR

    def dleq_derive_chal(self, x, y, a1, a2):
        commit = str(x)+str(y)+str(a1)+str(a2)
        try:
            commit = commit.encode()
        except AttributeError:
            pass 
        hs =  hashlib.sha256(commit).digest() 
        return self.ZR.hash(hs)

    def dleq_verify(self, x, y, chal, res):
        a1 = self.multiexp([x, self.g],[chal, res])
        a2 = self.multiexp([y, self.h],[chal, res])

        eLocal = self.dleq_derive_chal(x, a1, y, a2)
        return eLocal == chal

    def dleq_prove(self, alpha, x, y):
        w = self.ZR.random()
        a1 = self.g**w
        a2 = self.h**w
        e = self.dleq_derive_chal(x, a1, y, a2)
        return  e, w - e*alpha # return (challenge, response)

class PoK:
    def __init__(self, g, ZR, multiexp):
        self.g  = g
        self.ZR = ZR
        self.multiexp = multiexp

    def pok_derive_chal(self, x, a):
        commit = str(x)+str(a)
        try:
            commit = commit.encode()
        except AttributeError:
            pass 
        hs =  hashlib.sha256(commit).digest() 
        return self.ZR.hash(hs)

    def pok_verify(self, x, chal, res):
        a = self.multiexp([x, self.g],[chal, res])
        eLocal = self.pok_derive_chal(x, a)
        return eLocal == chal

    def pok_prove(self, alpha, x):
        w = self.ZR.rand()
        a = self.g**w
        e = self.pok_derive_chal(x, a)
        return  e, w - e*alpha # return (challenge, response)
    
class ADKG:
    def __init__(self, public_keys, private_key, g, h, n, t, deg, my_id, send, recv, curve_params, matrices, batch_size):
        self.public_keys, self.private_key, self.g, self.h = (public_keys, private_key, g, h)
        self.n, self.t, self.deg, self.my_id = (n, t, deg, my_id)
        self.sc = ceil((batch_size+1)/(t+1))
        self.batch_size = batch_size
        self.send, self.recv = (send, recv)
        self.ZR, self.G1, self.multiexp, self.dotprod = curve_params
        self.poly = polynomials_over(self.ZR)
        self.poly.clear_cache() #FIXME: Not sure why we need this.
        # Create a mechanism to split the `recv` channels based on `tag`
        self.subscribe_recv_task, self.subscribe_recv = subscribe_recv(recv)
        self.matrix = matrices

        # Create a mechanism to split the `send` channels based on `tag`
        def _send(tag):
            return wrap_send(tag, send)
        self.get_send = _send
        self.output_queue = asyncio.Queue()

        self.vi_shares_futures = [asyncio.Future() for _ in range(self.n)]

        self.benchmark_logger = logging.LoggerAdapter(
            logging.getLogger("benchmark_logger"), {"node_id": self.my_id}
        )

        self.rbctag_1 = {}
        self.rbctag_2 = {}
        self.rbctag_3 = {}
        self.rbctag_4 = {}

        self.rbcsend_1 = {}
        self.rbcsend_2 = {}
        self.rbcsend_3 = {}
        self.rbcsend_4 = {}

        self.rbcrecv_1 = {}
        self.rbcrecv_2 = {}
        self.rbcrecv_3 = {}
        self.rbcrecv_4 = {}

        self.abatag_1 = {}
        self.abatag_2 = {}

        self.abasend_1 = {}
        self.abasend_2 = {}

        self.abarecv_1 = {}
        self.abarecv_2 = {}
            
    def kill(self):
        try:
            self.subscribe_recv_task.cancel()
            for task in self.acss_tasks:
                task.cancel()
            self.acss.kill()
            self.acss_task.cancel()
        except Exception:
            logging.info("ADKG task finished")
        

    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        return self

    async def acss_step(self, outputs, values, acss_signal):
        # acsstag = ADKGMsgType.ACSS
        # acsssend, acssrecv = self.get_send(acsstag), self.subscribe_recv(acsstag)
        if self.my_id in range(self.n-self.t,self.n):
            self.acss = BadDealer(
                self.n,
                self.t,
                self.my_id,
                self.acsssend,
                self.acssrecv,
                self.ZR,
                None,
                range(self.n),
                self.sc
            )
        else:
            self.acss = Gossamer_acss(
                self.n,
                self.t,
                self.my_id,
                self.acsssend,
                self.acssrecv,
                self.ZR,
                None,
                range(self.n),
                self.sc
            )
        
        
        self.acss_tasks = [None] * self.n
        for i in range(self.n):
            if i == self.my_id:
                self.acss_tasks[i] = asyncio.create_task(self.acss.acss(0, values=values))
            else:
                self.acss_tasks[i] = asyncio.create_task(self.acss.acss(0, dealer_id=i))
            self.acss_tasks[i].add_done_callback(print_exception_callback)
        
        wait_flag = False

        while True:
            (dealer, _, shares, _) = await self.acss.output_queue.get()
            outputs[dealer] = shares

            self.benchmark_logger.info(f"Node-{self.my_id}: acss output {dealer}")

            # 
            if dealer in range(self.n-self.t, self.n):
                wait_flag = True
            if len(outputs) >= self.n - self.t and wait_flag:
                # print("Player " + str(self.my_id) + " Got shares from: " + str([output for output in outputs]))
                acss_signal.set()

            if len(outputs) == self.n:
                return    

 
    async def commonsubset(self, rbc_out, acss_outputs, acss_signal, rbc_signal, rbc_values):
        assert len(rbc_out) == self.n
        assert len(self.aba_inputs_1) == self.n
        assert len(self.aba_outputs_1) == self.n

        aba_inputted = [False] * self.n
        aba_values = [0] * self.n


        async def _recv_rbc(j):
            # rbc_values[j] = await rbc_out[j]
            rbcl = await rbc_out[j].get()
            
            rbcb = Bitmap(self.n, rbcl)
            rbc_values[j] = []
            for i in range(self.n):
                if rbcb.get_bit(i):
                    rbc_values[j].append(i)

            if not aba_inputted[j]:
                aba_inputted[j] = True
                self.aba_inputs_1[j].put_nowait(1)

            # self.benchmark_logger.info(f"aaa")
            
            while True:
                subset = True
                acss_signal.clear()
                # self.benchmark_logger.info(f"rbc_values[{j}]: {rbc_values[j]}")
                # self.benchmark_logger.info(f"acss_outputs.keys(): {rbc_values[j]}")
                for k in rbc_values[j]:
                    if k not in acss_outputs.keys():
                        subset = False
                        # self.benchmark_logger.info(f"instance {j}: {k} not in acss_outputs_1 {acss_outputs.keys()}")
                if subset:
                    self.coin_keys_1[j].put_nowait((acss_outputs, rbc_values[j]))
                    # self.benchmark_logger.info(f"rbc_values[{j}]: subset done")
                    return
                await acss_signal.wait()


        r_threads = []
        for j in range(self.n):
            t = asyncio.create_task(_recv_rbc(j))
            t.add_done_callback(print_exception_callback)  
            r_threads.append(t)


        async def _recv_aba(j):
            aba_values[j] = await self.aba_outputs_1[j].get()  # May block

            if sum(aba_values) >= 1:
                # Provide 0 to all other aba
                for k in range(self.n):
                    if not aba_inputted[k]:
                        aba_inputted[k] = True
                        self.aba_inputs_1[k].put_nowait(0)

        tasks = []
        for j in range(self.n):
            t = asyncio.create_task(_recv_aba(j))
            t.add_done_callback(print_exception_callback)  
            tasks.append(t)

        await asyncio.gather(*tasks)

        # self.benchmark_logger.info(f"ccc")

        # assert sum(aba_values) >= self.n - self.t  # Must have at least N-f committed
        assert sum(aba_values) >= 1  # Must have at least N-f committed


        # Wait for the corresponding broadcasts
        need = [j for j in range(self.n) if aba_values[j]]
        dont = [j for j in range(self.n) if not aba_values[j]]
        for j in dont:
            r_threads[j].cancel()
            rbc_values[j] = None

        # self.benchmark_logger.info(f"waiting all threads")
        
        await asyncio.gather(*[r_threads[j] for j in need])

        # self.benchmark_logger.info(f"all threads done")



            #     self.benchmark_logger.info(f"awaiting {j}-aba-rbc in agreement")
            #     await r_threads[j]
            #     assert rbc_values[j] is not None
            # else:
            #     r_threads[j].cancel()
            #     rbc_values[j] = None

        rbc_signal.set()

    async def agreement(self, key_proposal, acss_outputs, acss_signal, rbc_outputs):
        # aba_inputs = [asyncio.Queue() for _ in range(self.n)]
        # aba_outputs = [asyncio.Queue() for _ in range(self.n)]
        

        # coin_keys = [asyncio.Queue() for _ in range(self.n)]

        async def predicate(_key_proposal):
            kp = Bitmap(self.n, _key_proposal)
            kpl = []
            for ii in range(self.n):
                if kp.get_bit(ii):
                    kpl.append(ii)
            if len(kpl) <= self.t:
                return False

            while True:
                subset = True
                for kk in kpl:
                    if kk not in acss_outputs.keys():
                        subset = False
                if subset:
                    return True
                await acss_signal.wait()

        async def _setup(j):

            # # starting RBC
            # rbctag = ADKGMsgType.RBC + str(j)  # (R, msg)
            # rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)

            rbc_input = None
            if j == self.my_id:
                riv = Bitmap(self.n)
                for k in key_proposal:
                    riv.set_bit(k)
                rbc_input = bytes(riv.array)

            # rbc_outputs[j] =
                asyncio.create_task(
                    optqrbc(
                        self.rbctag_1[j],
                        self.my_id,
                        range(self.n),
                        self.t,
                        j,
                        predicate,
                        rbc_input,
                        rbc_outputs[j].put_nowait,
                        self.rbcsend_1[j],
                        self.rbcrecv_1[j],
                    )
                ).add_done_callback(print_exception_callback)

            # abatag = ADKGMsgType.ABA + str(j)  # (B, msg)
            # # abatag = j # (B, msg)
            # abasend, abarecv = self.get_send(abatag), self.subscribe_recv(abatag)

            # def bcast(o):
            #     for i in range(self.n):
            #         self.abasend_1[j](i, o)

            # aba_task = asyncio.create_task(
            #     tylerba(
            #         self.abatag_1[j],
            #         self.my_id,
            #         self.n,
            #         self.t,
            #         coin_keys[j].get,
            #         aba_inputs[j].get,
            #         aba_outputs[j].put_nowait,
            #         bcast,
            #         self.abarecv_1[j],
            #     )
            # )
            return self.aba_tasks_1[j]

        work_tasks = await asyncio.gather(*[_setup(j) for j in range(self.n)])
        rbc_signal = asyncio.Event()
        rbc_values = [None for i in range(self.n)]

        self.benchmark_logger.info(f"begin commonsubset")

        return (
            self.commonsubset(
                rbc_outputs,
                acss_outputs,
                acss_signal,
                rbc_signal,
                rbc_values
            ),
            self.derive_key(
                acss_outputs,
                acss_signal,
                rbc_values,
                rbc_signal,
            ),
            work_tasks,
        )

    async def derive_key(self, acss_outputs, acss_signal, rbc_values, rbc_signal):
        await rbc_signal.wait()
        rbc_signal.clear()

        self.mks = set() # master key set
        for ks in  rbc_values:
            if ks is not None:
                self.mks = self.mks.union(set(list(ks)))
                if len(self.mks) >= self.n-self.t:
                    break
        
        # Waiting for all ACSS to terminate
        for k in self.mks:
            if k not in acss_outputs:
                await acss_signal.wait()
                acss_signal.clear()

        # secrets = [[self.ZR(0)]*self.n for _ in range(self.sc-1)]
        # for idx in range(self.sc):
        #     for node in range(self.n):
        #         if node in self.mks:
        #             secrets[idx][node] = acss_outputs[node]['shares'][idx]
        self.benchmark_logger.info(f"mvba set = {self.mks}")

        secrets = {}
        for idx in range(self.sc):
            secrets[idx] = []
            for i in list(self.mks)[:self.n-self.t]:
                secrets[idx].append(acss_outputs[i][idx])

        # self.benchmark_logger.info(f"1")

        randomness = []
        matrix = self.matrix
        for idx in range(self.sc):
            result = np.matmul(matrix, secrets[idx])
            randomness.extend(result.tolist())
        
        # self.benchmark_logger.info(f"2")

        private_key_shares = randomness[:self.batch_size]
        blinding_shares = randomness[-1]    
        public_key_shares = [self.g**private_key_shares[i] for i in range(self.batch_size)]
        blinding_shares_group = self.g**blinding_shares

        # self.benchmark_logger.info(f"3")
        
        return (public_key_shares, private_key_shares, blinding_shares_group, blinding_shares)
        # z_shares = [self.ZR(0)]*self.n
        # r_shares = [self.ZR(0)]*self.n
        # for i in range(self.n):
        #     for sec in range(self.sc-1):
        #         z_shares[i] = z_shares[i] + self.dotprod(self.matrix[sec][i], secrets[sec])
        #         r_shares[i] = r_shares[i] + self.dotprod(self.matrix[sec][i], randomness[sec])

        
        # # Sending PREKEY messages
        # keytag = ADKGMsgType.PREKEY
        # send, recv = self.get_send(keytag), self.subscribe_recv(keytag)

        # for i in range(self.n):
        #     send(i, (z_shares[i], r_shares[i]))
        
        # sk_shares = []
        # rk_shares = []

        # secret, random = None, None
        # while True:
        #     (sender, msg) = await recv()
        #     sk_share, rk_share = msg

        #     sk_shares.append([sender+1, sk_share])
        #     rk_shares.append([sender+1, rk_share])

        #     # Interpolating the share
        #     if len(sk_shares) >= self.t+1:    
        #         secret =  self.poly.interpolate_at(sk_shares, 0)
        #         random =  self.poly.interpolate_at(rk_shares, 0)
        #         commit = self.G1.identity()
        #         for sec in range(self.sc-1):
        #             commit = commit*self.multiexp(commits[sec], self.matrix[sec][self.my_id])
        #         if self.multiexp([self.g, self.h],[secret, random]) == commit:
        #             break
        #         # TODO(@sourav): Implement the fallback path

        # mx = self.g**secret
        # my = self.h**random
        # gpok = PoK(self.g, self.ZR, self.multiexp)
        # hpok = PoK(self.h, self.ZR, self.multiexp)
        # gchal, gres = gpok.pok_prove(secret, mx)
        # hchal, hres = hpok.pok_prove(random, my)

        # keytag = ADKGMsgType.KEY
        # send, recv = self.get_send(keytag), self.subscribe_recv(keytag)

        # for i in range(self.n):
        #     send(i, (mx, my, gchal, gres, hchal, hres))
        
        # pk_shares = [[self.my_id+1, mx]]
        # rk_shares = [[self.my_id+1, my]]
        # while True:
        #     (sender, msg) = await recv()
        #     if sender != self.my_id:
        #         x, y, gchal, gres, hchal, hres = msg
        #         valid_pok = gpok.pok_verify(x, gchal, gres) and hpok.pok_verify(y, hchal, hres)
        #         if valid_pok:
        #             pk_shares.append([sender+1, x])
        #             rk_shares.append([sender+1, y])

        #     if len(pk_shares) > self.deg:
        #         break
        # pk =  interpolate_g1_at_x(pk_shares, 0, self.G1, self.ZR)
        # rk =  interpolate_g1_at_x(rk_shares, 0, self.G1, self.ZR)
        # com0 = self.multiexp(commits[0], [self.ZR(1)]*self.n)
        # # TODO:(@sourav) FIXME! Add the fallback path
        # assert pk*rk == com0
        # return (self.mks, secret, pk)

    async def agreement_rbc(self, key_proposal, rbc_step_outputs, rbc_step_signal, rbc_outputs):
        # aba_inputs = [asyncio.Queue() for _ in range(self.n)]
        # aba_outputs = [asyncio.Queue() for _ in range(self.n)]
        

        # coin_keys = [asyncio.Queue() for _ in range(self.n)]

        async def predicate(_key_proposal):
            kp = Bitmap(self.n, _key_proposal)
            kpl = []
            for ii in range(self.n):
                if kp.get_bit(ii):
                    kpl.append(ii)
            if len(kpl) <= self.t:
                return False

            while True:
                subset = True
                rbc_step_signal.clear()
                for kk in kpl:
                    if kk not in rbc_step_outputs.keys():
                        subset = False
                        # rbc_step_signal.clear()
                if subset:
                    return True
                await rbc_step_signal.wait()

        async def _setup(j):

            # starting RBC
            # rbctag = ADKGMsgType.RBC + 'r' + str(j)  # (R, msg)
            # rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)

            rbc_input = None
            if j == self.my_id:
                riv = Bitmap(self.n)
                for k in key_proposal:
                    riv.set_bit(k)
                rbc_input = bytes(riv.array)

                # rbc_outputs[j] =
                asyncio.create_task(
                    optqrbc(
                        self.rbctag_2[j],
                        self.my_id,
                        range(self.n),
                        self.t,
                        j,
                        predicate,
                        rbc_input,
                        rbc_outputs[j].put_nowait,
                        self.rbcsend_2[j],
                        self.rbcrecv_2[j],
                    )
                ).add_done_callback(print_exception_callback)

            # abatag = ADKGMsgType.ABA + 'r' + str(j)  # (B, msg)
            # # abatag = j # (B, msg)
            # abasend, abarecv = self.get_send(abatag), self.subscribe_recv(abatag)

            # def bcast(o):
            #     for i in range(self.n):
            #         self.abasend_2[j](i, o)

            # aba_task = asyncio.create_task(
            #     tylerba(
            #         self.abatag_2[j],
            #         self.my_id,
            #         self.n,
            #         self.t,
            #         coin_keys[j].get,
            #         aba_inputs[j].get,
            #         aba_outputs[j].put_nowait,
            #         bcast,
            #         self.abarecv_2[j],
            #     )
            # )
            return self.aba_tasks_2[j]

        work_tasks = await asyncio.gather(*[_setup(j) for j in range(self.n)])
        rbc_signal = asyncio.Event()
        rbc_values = [None for i in range(self.n)]

        # self.benchmark_logger.info(f"ddd")

        return (
            self.commonsubset_rbc(
                rbc_outputs,
                rbc_step_outputs,
                rbc_step_signal,
                rbc_signal,
                rbc_values,
                # [_.put_nowait for _ in coin_keys],
                # [_.put_nowait for _ in aba_inputs],
                # [_.get for _ in aba_outputs],
            ),
            self.derive_key_rbc(
                rbc_step_outputs,
                rbc_step_signal,
                rbc_values,
                rbc_signal,
            ),
            work_tasks,
        )

    async def commonsubset_rbc(self, rbc_out, acss_outputs, acss_signal, rbc_signal, rbc_values):
        assert len(rbc_out) == self.n
        assert len(self.aba_inputs_2) == self.n
        assert len(self.aba_outputs_2) == self.n

        aba_inputted = [False] * self.n
        aba_values = [0] * self.n

        # self.benchmark_logger.info(f"aaa")

        async def _recv_rbc(j):
            # rbc_values[j] = await rbc_out[j]
            rbcl = await rbc_out[j].get()
            # self.benchmark_logger.info(f"rbcl[{j}]")
            rbcb = Bitmap(self.n, rbcl)
            rbc_values[j] = []
            for i in range(self.n):
                if rbcb.get_bit(i):
                    rbc_values[j].append(i)

            if not aba_inputted[j]:
                aba_inputted[j] = True
                self.aba_inputs_2[j].put_nowait(1)

            while True:
                subset = True
                acss_signal.clear()
                for k in rbc_values[j]:
                    if k not in acss_outputs.keys():
                        # self.benchmark_logger.info(f"instance {j}: {k} not in rbc_outputs {acss_outputs.keys()}")
                        subset = False
                        
                if subset:
                    self.coin_keys_2[j].put_nowait((acss_outputs, rbc_values[j]))
                    return
                await acss_signal.wait()

        r_threads = [asyncio.create_task(_recv_rbc(j)) for j in range(self.n)]

        # self.benchmark_logger.info(f"bbb")

        async def _recv_aba(j):
            aba_values[j] = await self.aba_outputs_2[j].get()  # May block

            # self.benchmark_logger.info(f"aba_values[{j}]: {aba_values[j]}")

            if sum(aba_values) >= 1:
                # Provide 0 to all other aba
                for k in range(self.n):
                    if not aba_inputted[k]:
                        aba_inputted[k] = True
                        self.aba_inputs_2[k].put_nowait(0)

        await asyncio.gather(*[asyncio.create_task(_recv_aba(j)) for j in range(self.n)])

        # self.benchmark_logger.info(f"aa")
        # assert sum(aba_values) >= self.n - self.t  # Must have at least N-f committed
        assert sum(aba_values) >= 1  # Must have at least N-f committed

        # self.benchmark_logger.info(f"bb")

        # Wait for the corresponding broadcasts
        for j in range(self.n):
            if aba_values[j]:
                await r_threads[j]
                assert rbc_values[j] is not None
                # self.benchmark_logger.info(f"cc:{j}")
            else:
                r_threads[j].cancel()
                rbc_values[j] = None

        rbc_signal.set()

    async def derive_key_rbc(self, rbc_step_outputs, rbc_step_signal, rbc_values, rbc_signal):
        await rbc_signal.wait()
        rbc_signal.clear()

        self.mks_rbc = set() # master key set
        for ks in  rbc_values:
            if ks is not None:
                self.mks_rbc = self.mks_rbc.union(set(list(ks)))
                if len(self.mks_rbc) >= self.n-self.t:
                    break
        
        # Waiting for all ACSS to terminate
        for k in self.mks_rbc:
            if k not in rbc_step_outputs:
                await rbc_step_signal.wait()
                rbc_step_signal.clear()

        public_key_shares = {}
        blinding_shares_group = {}
        for i in list(self.mks_rbc)[:self.n-self.t]:
            public_key_shares[i], blinding_shares_group[i] = loads(rbc_step_outputs[i])

        return public_key_shares, blinding_shares_group, self.mks_rbc

    async def rbc_step(self, outputs, pk_shares, b_shares_group, rbc_signal, output_rbc_setp):

        async def predicate(m=None):
            return True 

        if self.my_id in range(self.t):
            b_shares_group = self.g ** self.ZR.random()
        
        # self.rbc_tasks = [None] * self.n
        # output = [asyncio.Queue() for _ in range(self.n)]
        for i in range(self.n):
            # rbctag = ADKGMsgType.RBC + 'step' + str(i)
            # rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)
            if i == self.my_id:
                self.rbc_tasks_3[i] = asyncio.create_task(
                    optqrbc(
                       self.rbctag_3[i],
                        self.my_id,
                        range(self.n),
                        self.t,
                        self.my_id,
                        predicate,
                        dumps([pk_shares,b_shares_group]),
                        output_rbc_setp[i].put_nowait,
                        self.rbcsend_3[i],
                        self.rbcrecv_3[i],
                    ))
                self.rbc_tasks_3[i].add_done_callback(print_exception_callback)
            # else:
            #     self.rbc_tasks[i] = asyncio.create_task(
            #         optqrbc(
            #             rbctag,
            #             self.my_id,
            #             range(self.n),
            #             self.t,
            #             i,
            #             predicate,
            #             None,
            #             output[i].put_nowait,
            #             rbcsend,
            #             rbcrecv
            #         ))
        
        # a = await output[0].get()

        async def wait_one(idx: int, q: asyncio.Queue):
            item = await q.get()   
            return idx, item        
        tasks = [asyncio.create_task(wait_one(i, q)) for i, q in enumerate(output_rbc_setp)]  
        con = 0
        for fut in asyncio.as_completed(tasks):
            idx, item = await fut
            outputs[idx] = item
            con += 1
            if con >= self.n - self.t:
                rbc_signal.set()
                # break
            if con == self.n:
                return    
            
    async def pk_derive(self, b_shares, sk_shares, pk_shares, b_shares_group):
        challenge = []
        for i in range(self.batch_size):
            data = dumps(list(self.mks_rbc) + [i.to_bytes(2, 'big')])
            challenge.append(self.ZR.hash(data))

        vi = b_shares
        for i in range(self.batch_size):
            vi = vi + challenge[i] * sk_shares[i]

        vitag = ADKGMsgType.vi
        visend, virecv = self.get_send(vitag), self.subscribe_recv(vitag)
        for i in range(self.n):
            visend(i, vi)

        robust_field = GF(Subgroup.BLS12_381)

        async def batch_robust_reconstruct(B):
            res = asyncio.Future()
            point = EvalPoint(robust_field, self.n, use_omega_powers=False)

            def cb(r):
                p, errors = r.result()
                if p is None:
                    logging.error(
                        f"Robust reconstruction for share (id:) "
                        f"failed with errors: {errors}!"
                    )
                    res.set_exception(
                        adkgError(f"Failed to open share !")
                    )
                else:
                    res.set_result((p, errors))

            reconstruction_post = asyncio.create_task(
                    robust_reconstruct(self.vi_shares_futures, robust_field, self.n, self.t, point, self.t, B)
                )
            reconstruction_post.add_done_callback(cb)
            poly, errors = await res
            poly_rec = poly
            
            return poly_rec 

        reconstruction_task = asyncio.create_task(
                                batch_robust_reconstruct(1)) 


        vi_shares = []
        count = 0
        vx = None
        while True:
            sender, msg = await virecv()
            vi_shares.append([sender+1, msg])
            self.vi_shares_futures[sender].set_result((sender+1, [robust_field(int(msg))]))
            count += 1
            if reconstruction_task.done():
                vx = reconstruction_task.result()
                break
            else:
                if count == self.n:
                    vx = await reconstruction_task
                    break
        
        vx=vx[0]
        # vx = self.poly.interpolate(vi_shares)
        self.benchmark_logger.info(f"Node-{self.my_id}: mks_rbc: {self.mks_rbc}")

        # verification
        pk_shares_output = [[] for _ in range(self.batch_size)]
        con = 0
        for i in list(self.mks_rbc)[:self.n-self.t]:
            vig_left = self.g**self.ZR(int(vx(i+1)))
            vig_right = self.multiexp(pk_shares[i] + [b_shares_group[i]], challenge+[self.ZR(1)]) 
            if vig_left == vig_right:
                con += 1
                for idx in range(self.batch_size):
                    pk_shares_output[idx].append([i+1, pk_shares[i][idx]])
                if con == self.t+1:
                    break
            else:
                self.benchmark_logger.info(f"Node-{self.my_id}: pk_derive failed for sender {i}")
        
        pk = [[] for _ in range(self.batch_size)]
        for idx in range(self.batch_size):
            pk[idx] = interpolate_g1_at_x(pk_shares_output[idx], 0, self.G1, self.ZR)


        return pk

        



    async def run_adkg(self, start_time):
        logging.info(f"Starting ADKG for node {self.my_id}")

        async def predicate(m=None):
            return True 

        acsstag = ADKGMsgType.ACSS
        self.acsssend, self.acssrecv = self.get_send(acsstag), self.subscribe_recv(acsstag)
        
        rbc_outputs_1 = [asyncio.Queue() for _ in range(self.n)]
        for i in range(self.n):
            self.rbctag_1[i] = ADKGMsgType.RBC + str(i)  # (R, msg)
            self.rbcsend_1[i] = self.get_send(self.rbctag_1[i])
            self.rbcrecv_1[i] = self.subscribe_recv(self.rbctag_1[i])
            if i != self.my_id:
                asyncio.create_task(
                        optqrbc(
                            self.rbctag_1[i],
                            self.my_id,
                            range(self.n),
                            self.t,
                            i,
                            predicate,
                            None,
                            rbc_outputs_1[i].put_nowait,
                            self.rbcsend_1[i],
                            self.rbcrecv_1[i],
                        )
                    ).add_done_callback(print_exception_callback)

        rbc_outputs_2 = [asyncio.Queue() for _ in range(self.n)]

        for i in range(self.n):
            self.rbctag_2[i] = ADKGMsgType.RBC + 'r' + str(i)  # (R, msg)
            self.rbcsend_2[i] = self.get_send(self.rbctag_2[i])
            self.rbcrecv_2[i] = self.subscribe_recv(self.rbctag_2[i])
            if i != self.my_id:
                asyncio.create_task(
                        optqrbc(
                            self.rbctag_2[i],
                            self.my_id,
                            range(self.n),
                            self.t,
                            i,
                            predicate,
                            None,
                            rbc_outputs_2[i].put_nowait,
                            self.rbcsend_2[i],
                            self.rbcrecv_2[i],
                        )
                    ).add_done_callback(print_exception_callback)

        for i in range(self.n):
            self.rbctag_3[i] = ADKGMsgType.RBC + 'step' + str(i)  # (R, msg)
            self.rbcsend_3[i] = self.get_send(self.rbctag_3[i])
            self.rbcrecv_3[i] = self.subscribe_recv(self.rbctag_3[i])


        rbc_outputs_3 = [asyncio.Queue() for _ in range(self.n)]
        self.rbc_tasks_3 = [None] * self.n
        for i in range(self.n):
            if i != self.my_id:
                self.rbc_tasks_3[i] = asyncio.create_task(
                    optqrbc(
                        self.rbctag_3[i],
                        self.my_id,
                        range(self.n),
                        self.t,
                        i,
                        predicate,
                        None,
                        rbc_outputs_3[i].put_nowait,
                        self.rbcsend_3[i],
                        self.rbcrecv_3[i]
                    ))
                self.rbc_tasks_3[i].add_done_callback(print_exception_callback)

       

        self.aba_inputs_1 = [asyncio.Queue() for _ in range(self.n)]
        self.aba_outputs_1 = [asyncio.Queue() for _ in range(self.n)]
        self.aba_tasks_1 = [None] * self.n
        self.coin_keys_1 = [asyncio.Queue() for _ in range(self.n)]
        for i in range(self.n):
            self.abatag_1[i] = ADKGMsgType.ABA + str(i)  # (B, msg)
            self.abasend_1[i] = self.get_send(self.abatag_1[i])
            self.abarecv_1[i] = self.subscribe_recv(self.abatag_1[i])

            def make_bcast(i):
                def bcast(o):
                    for j in range(self.n):
                        self.abasend_1[i](j, o)
                return bcast

            self.aba_tasks_1[i] = asyncio.create_task(
                tylerba(
                    self.abatag_1[i],
                    self.my_id,
                    self.n,
                    self.t,
                    self.coin_keys_1[i].get,
                    self.aba_inputs_1[i].get,
                    self.aba_outputs_1[i].put_nowait,
                    make_bcast(i),
                    self.abarecv_1[i],
                )
            )
            self.aba_tasks_1[i].add_done_callback(print_exception_callback)


        self.aba_inputs_2 = [asyncio.Queue() for _ in range(self.n)]
        self.aba_outputs_2 = [asyncio.Queue() for _ in range(self.n)]
        self.aba_tasks_2 = [None] * self.n
        self.coin_keys_2 = [asyncio.Queue() for _ in range(self.n)]
        for i in range(self.n):
            self.abatag_2[i] = ADKGMsgType.ABA + 'r' + str(i)  # (B, msg)
            self.abasend_2[i] = self.get_send(self.abatag_2[i])
            self.abarecv_2[i] = self.subscribe_recv(self.abatag_2[i])

            def make_bcast(i):
                def bcast(o):
                    for j in range(self.n):
                        self.abasend_2[i](j, o)
                return bcast

            self.aba_tasks_2[i] = asyncio.create_task(
                tylerba(
                    self.abatag_2[i],
                    self.my_id,
                    self.n,
                    self.t,
                    self.coin_keys_2[i].get,
                    self.aba_inputs_2[i].get,
                    self.aba_outputs_2[i].put_nowait,
                    make_bcast(i),
                    self.abarecv_2[i],
                )
            )
            self.aba_tasks_2[i].add_done_callback(print_exception_callback)


        acss_outputs = {}
        acss_signal = asyncio.Event()

        acss_start_time = time.time()
        values =[self.ZR.rand() for _ in range(self.sc)]
        logging.debug(f"Node-{self.my_id}: ACSS begin")
        self.acss_task = asyncio.create_task(self.acss_step(acss_outputs, values, acss_signal))
        self.acss_task.add_done_callback(print_exception_callback)
        await acss_signal.wait()
        acss_signal.clear()

        acss_time = time.time() - acss_start_time
        self.benchmark_logger.info(f"passive ACSS time: {(acss_time)}")
        logging.debug(f"Node-{self.my_id}: ACSS outputs")
        key_proposal = list(acss_outputs.keys())
        create_acs_task = asyncio.create_task(self.agreement(key_proposal, acss_outputs, acss_signal,rbc_outputs_1))
        acs, key_task, work_tasks = await create_acs_task
        await acs
        output = await key_task
        adkg_time = time.time()-start_time
        await asyncio.gather(*work_tasks)
        pk_shares_self, sk_shares, b_shares_group_self, b_shares = output

        logging.debug(f"Node-{self.my_id}: mvba acss outputs")

        # faulty
        

        rbc_outputs = {}
        rbc_signal = asyncio.Event()
        self.rbc_task = asyncio.create_task(self.rbc_step(rbc_outputs, pk_shares_self, b_shares_group_self, rbc_signal, rbc_outputs_3))
        self.rbc_task.add_done_callback(print_exception_callback)
        await rbc_signal.wait()
        rbc_signal.clear()
        logging.debug(f"Node-{self.my_id}: RBC outputs")

        key_proposal = list(rbc_outputs.keys())
        create_rbc_task = asyncio.create_task(self.agreement_rbc(key_proposal, rbc_outputs, rbc_signal, rbc_outputs_2))
        create_rbc_task.add_done_callback(print_exception_callback)
        acs, key_task, work_tasks = await create_rbc_task
        await acs
        output = await key_task
        adkg_time = time.time()-start_time
        await asyncio.gather(*work_tasks)

        pk_shares, b_shares_group, mvba_rbc_set = output

        logging.debug(f"Node-{self.my_id}: mvba rbc output")

        pk_derive_task = asyncio.create_task(self.pk_derive(b_shares, sk_shares, pk_shares, b_shares_group))
        pk = await pk_derive_task

        logging.debug(f"Node-{self.my_id}: passive pk output, pk = {pk}")

        self.output_queue.put_nowait((values, self.mks, pk, sk_shares))


        # sc

        # self.output_queue.put_nowait((values[1], mks, sk, pk))
        
        # self.benchmark_logger.info("ADKG time: %f", adkg_time)
        # logging.info(f"ADKG finished! Node {self.my_id}, time: {adkg_time} (seconds)")