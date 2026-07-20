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

from Kairos.distribute.tylerba import tylerba
from Kairos.distribute.optqrbc import optqrbc
import math

import logging

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)


class ADKGMsgType:
    ACSS = "A"
    RBC = "R"
    ABA = "B"
    vi = "V"  # 用于 Phase 3, 对应算法中的 v_j(i)
    Fvi = "F"


class CP:
    def __init__(self, g, h, ZR):
        self.g = g
        self.h = h
        self.ZR = ZR

    def dleq_derive_chal(self, x, y, a1, a2):
        commit = str(x) + str(y) + str(a1) + str(a2)
        try:
            commit = commit.encode()
        except AttributeError:
            pass
        hs = hashlib.sha256(commit).digest()
        return self.ZR.hash(hs)

    def dleq_verify(self, x, y, chal, res):
        a1 = self.multiexp([x, self.g], [chal, res])
        a2 = self.multiexp([y, self.h], [chal, res])

        eLocal = self.dleq_derive_chal(x, a1, y, a2)
        return eLocal == chal

    def dleq_prove(self, alpha, x, y):
        w = self.ZR.random()
        a1 = self.g ** w
        a2 = self.h ** w
        e = self.dleq_derive_chal(x, a1, y, a2)
        return e, w - e * alpha  # return (challenge, response)


class PoK:
    def __init__(self, g, ZR, multiexp):
        self.g = g
        self.ZR = ZR
        self.multiexp = multiexp

    def pok_derive_chal(self, x, a):
        commit = str(x) + str(a)
        try:
            commit = commit.encode()
        except AttributeError:
            pass
        hs = hashlib.sha256(commit).digest()
        return self.ZR.hash(hs)

    def pok_verify(self, x, chal, res):
        a = self.multiexp([x, self.g], [chal, res])
        eLocal = self.pok_derive_chal(x, a)
        return eLocal == chal

    def pok_prove(self, alpha, x):
        w = self.ZR.rand()
        a = self.g ** w
        e = self.pok_derive_chal(x, a)
        return e, w - e * alpha  # return (challenge, response)


class ADKG:
    def __init__(self, public_keys, private_key, g, h, n, t, deg, my_id, send, recv, curve_params, matrices,
                 batch_size):
        self.public_keys, self.private_key, self.g, self.h = (public_keys, private_key, g, h)
        # f (malicious tolerance) -> t
        # t (threshold) -> deg
        # b (batch size) -> batch_size
        self.n, self.t, self.deg, self.my_id = (n, t, deg, my_id)
        self.batch_size = batch_size

        # 算法中的 l-t (多项式 F 的度) 对应 self.deg - self.t
        # 系数向量 [h_j] 的数量为 (l-t)+1
        # 每个 [h_j] 的大小为 b+1
        self.deg_F = self.deg - self.t
        self.num_hj = self.deg_F + 1
        self.size_hj = self.batch_size + 1
        #self.sc = self.num_hj * self.size_hj  # randomness sharing batch size
        self.sc = self.batch_size + 1

        self.send, self.recv = (send, recv)
        self.ZR, self.G1, self.multiexp, self.dotprod = curve_params
        self.poly = polynomials_over(self.ZR)
        self.poly.clear_cache()  # FIXME: Not sure why we need this.
        # Create a mechanism to split the `recv` channels based on `tag`
        self.subscribe_recv_task, self.subscribe_recv = subscribe_recv(recv)
        self.matrix = matrices

        # Create a mechanism to split the `send` channels based on `tag`
        def _send(tag):
            return wrap_send(tag, send)

        self.get_send = _send
        self.output_queue = asyncio.Queue()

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


        self.rbctag_passive_list =  [dict() for _ in range(self.t+1)]
        self.rbcsend_passive_list =  [dict() for _ in range(self.t+1)]
        self.rbcrecv_passive_list =  [dict() for _ in range(self.t+1)]

        self.abatag_passive_list =  [dict() for _ in range(self.t+1)]
        self.abasend_passive_list =  [dict() for _ in range(self.t+1)]
        self.abarecv_passive_list =  [dict() for _ in range(self.t+1)]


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
        try:

            self.kill()
        finally:
            return False  # 或者直接 return None

    async def acss_step(self, outputs, values, acss_signal):
       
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
                self.acss_tasks[i].add_done_callback(print_exception_callback)
            else:
                self.acss_tasks[i] = asyncio.create_task(self.acss.acss(0, dealer_id=i))
                self.acss_tasks[i].add_done_callback(print_exception_callback)

        while True:
            (dealer, _, shares, _) = await self.acss.output_queue.get()
            outputs[dealer] = shares
            if len(outputs) >= self.n - self.t:
                # print("Player " + str(self.my_id) + " Got shares from: " + str([output for output in outputs]))
                acss_signal.set()
                if len(outputs) == self.n - self.t:
                    self.benchmark_logger.info(f"locally get n-f ACSS")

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
                        self.benchmark_logger.info(f"instance {j}: {k} not in acss_outputs_1 {acss_outputs.keys()}")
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

        self.benchmark_logger.info(f"ccc")

        # assert sum(aba_values) >= self.n - self.t  # Must have at least N-f committed
        assert sum(aba_values) >= 1  # Must have at least N-f committed


        # Wait for the corresponding broadcasts
        need = [j for j in range(self.n) if aba_values[j]]
        dont = [j for j in range(self.n) if not aba_values[j]]
        for j in dont:
            r_threads[j].cancel()
            rbc_values[j] = None

        self.benchmark_logger.info(f"waiting all threads")
        
        await asyncio.gather(*[r_threads[j] for j in need])

        self.benchmark_logger.info(f"all threads done")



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

    # 此函数实现算法 Phase #1
    async def derive_key(self, acss_outputs, acss_signal, rbc_values, rbc_signal):

        await rbc_signal.wait()
        rbc_signal.clear()

        self.mks = set()  # master key set
        for ks in rbc_values:
            if ks is not None:
                self.mks = self.mks.union(set(list(ks)))
                if len(self.mks) >= self.n - self.t:
                    break
                

        # Waiting for all ACSS to terminate
        for k in self.mks:
            if k not in acss_outputs:
                await acss_signal.wait()

        self.benchmark_logger.info(f"mks_ACSS_list: {self.mks}")   

        secrets = {}
        for idx in range(self.sc):
            secrets[idx] = []

            for i in sorted(list(self.mks))[:self.n - self.t]:
                secrets[idx].append(acss_outputs[i][idx])


        u_i = []
        matrix = self.matrix
        for idx in range(self.sc):
            result = np.matmul(matrix, secrets[idx])
            for i in range(self.num_hj):
                u_i.append(result[i])


        # 步骤 3 & 4: 将 `[u]i` 向量划分为 `num_hj` 组，每组大小为 `size_hj`
        # 这些组即为 `[h_0]i, ..., [h_{l-t}]i`
        h_j_i_vectors = []
        for j in range(self.num_hj):
            start = j * self.size_hj
            end = start + self.size_hj
            h_j_i_vectors.append(np.array(u_i[start:end]))

        # 步骤 5: 计算 F(i) = [h_0]i + i[h_1]i + ... + i^{l-t}[h_{l-t}]i
        F_i = np.array([self.ZR(0)] * self.size_hj)
        for j in range(self.num_hj):
            term = h_j_i_vectors[j] * ((self.my_id+1) ** j)
            F_i = F_i + term


        F_i = F_i.tolist()

        # 步骤 6: F(i) 的前 b 个条目记为 H(i)
        H_i = F_i[:self.batch_size]

        # 步骤 7: 密钥对份额 ski = H(i), pki = H(i)G
        private_key_shares = H_i
        public_key_shares = [self.g ** sk for sk in private_key_shares]

        # 步骤 8: F(i) 的第 (b+1) 个条目记为 E(i)
        blinding_share_scalar = F_i[self.batch_size]

        # 步骤 9: 致盲份额 ei = E(i)G
        blinding_share_group = self.g ** blinding_share_scalar

        # 返回生成的所有份额，以及 h_j 向量
        return (public_key_shares, private_key_shares, blinding_share_group, blinding_share_scalar, h_j_i_vectors)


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
                        self.benchmark_logger.info(f"instance {j}: {k} not in rbc_outputs {acss_outputs.keys()}")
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

        self.mks_rbc = set()  # master key set
        for ks in rbc_values:
            if ks is not None:
                self.mks_rbc = self.mks_rbc.union(set(list(ks)))
                if len(self.mks_rbc) >= self.n - self.t:
                    break

        # Waiting for all ACSS to terminate
        for k in self.mks_rbc:
            if k not in rbc_step_outputs:
                await rbc_step_signal.wait()

        public_key_shares = {}
        blinding_shares_group = {}
        for i in sorted(list(self.mks_rbc)):
            public_key_shares[i], blinding_shares_group[i] = loads(rbc_step_outputs[i])
        
        # self.benchmark_logger.info(f"derive key")

        return public_key_shares, blinding_shares_group, self.mks_rbc

    async def rbc_step(self, outputs, pk_shares, b_shares_group, rbc_signal, output_rbc_setp, rbc_signal_single):

        async def predicate(m=None):
            return True 
        
        for i in range(self.n):
            if i == self.my_id:
                # rbctag = ADKGMsgType.RBC + 'step' + str(i)
                # rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)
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

        async def wait_one(idx: int, q: asyncio.Queue):
            item = await q.get()   
            return idx, item     

        # self.benchmark_logger.info(f"waiting for n-f rbc")   
        self.rbc_wait_tasks = [asyncio.create_task(wait_one(i, q)) for i, q in enumerate(output_rbc_setp)]  
        con = 0
        for fut in asyncio.as_completed(self.rbc_wait_tasks):
            idx, item = await fut
            # self.benchmark_logger.info(f"{idx}-rbc is done")
            rbc_signal_single.set()
            outputs[idx] = item
            self.pk_shares_passive[idx].put_nowait(item)
            con += 1
            if con >= self.n - self.t:
                # if con == self.n - self.t:
                    # self.benchmark_logger.info(f"{con} rbc done")
                rbc_signal.set()
            if con == self.n:
                return     

    # 此函数实现算法 Phase #3 和 Phase #4
    async def pk_derive(self, h_j_i_vectors, pk_shares_from_rbc, b_shares_group_from_rbc, iteration):

        # --- Phase #3: high-threshold script generation ---

        # 步骤 11: 计算 b 维挑战向量 r
        r = []
        mks_rbc_list = sorted(list(self.mks_rbc))

        self.benchmark_logger.info(f"mks_rbc_list: {mks_rbc_list}")   
        base_data = dumps(mks_rbc_list)
        for i in range(self.batch_size):
            data = base_data + i.to_bytes(2, 'big')
            r.append(self.ZR.hash(data))

        # 步骤 13: 计算 v_j(i) = (r || 1) . [h_j]i
        r_extended = r + [self.ZR(1)]
        my_v_j_values = []
        for j in range(self.num_hj):
            # dotprod 是 (list, list) -> scalar
            v_j_i = self.dotprod(h_j_i_vectors[j].tolist(), r_extended)
            my_v_j_values.append(v_j_i)

        # 步骤 14: 多播 v_j(i) 值给所有节点
        vitag = ADKGMsgType.vi + str(iteration)
        visend, virecv = self.get_send(vitag), self.subscribe_recv(vitag)
        for i in range(self.n):
            visend(i, dumps(my_v_j_values))

        collected_v_j = []
        while len(collected_v_j) < self.t + 1:
            sender, msg = await virecv()
            v_j_from_sender = loads(msg)
            collected_v_j.append((sender + 1, v_j_from_sender))

        # 对每个 j 插值得到 v_j(x) 多项式
        v_j_polys = []
        for j in range(self.num_hj):
            points = []
            for sender_id, v_j_list in collected_v_j:
                points.append([sender_id, v_j_list[j]])
            poly = self.poly.interpolate(points)
            v_j_polys.append(poly)

        # --- Phase #4: public keys derivation ---

        # 步骤 18: 计算 v(x) = v_0(x) + x*v_1(x) + ...
        #v_poly = self.poly.zero()
        v_poly = self.poly([self.ZR(0)])
        for j in range(self.num_hj):
            monomial_coeffs = [self.ZR(0)] * (j + 1)
            monomial_coeffs[j] = self.ZR(1)
            monomial = self.poly(monomial_coeffs)
            term = v_j_polys[j] * monomial
            v_poly = v_poly + term

        # 步骤 19 & 20: 验证并收集有效的公钥份额
        Q_pk = {}  # 存储通过验证的 {节点ID: 公钥份额向量}
        for nu in list(self.mks_rbc):
            eval_point = nu + 1

            # v(ν)G
            lhs = self.g ** v_poly(eval_point)

            # r * pk_ν + e_ν
            pk_nu_vector = pk_shares_from_rbc[nu]
            e_nu = b_shares_group_from_rbc[nu]
            bases = pk_nu_vector + [e_nu]
            exponents = r + [self.ZR(1)]
            rhs = self.multiexp(bases, exponents)

            if lhs == rhs:
                Q_pk[nu] = pk_nu_vector

        # 步骤 21: 检查是否有足够的有效份额
        if len(Q_pk) < self.deg + 1:
            logging.error(
                f"Node {self.my_id}: Not enough valid shares to reconstruct public key. Needed {self.deg + 1}, got {len(Q_pk)}")
            return None

        # 步骤 22 & 23: 插值得到最终的公钥
        final_pks = []
        nodes_to_use = sorted(list(Q_pk.keys()))[:self.deg + 1]

        # 对 b 个密钥中的每一个进行插值
        for k in range(self.batch_size):
            interpolation_points = []
            for node_id in nodes_to_use:
                point = [node_id + 1, Q_pk[node_id][k]]
                interpolation_points.append(point)

            # 插值 H_k(x) 并在 x=0 处求值得到最终公钥 pk_k
            pk_k = interpolate_g1_at_x(interpolation_points, 0, self.G1, self.ZR)
            final_pks.append(pk_k)

        return final_pks

    async def pk_derive_passive(self, h_j_i_vectors, index):
        # --- Phase #3: high-threshold script generation ---

        # self.benchmark_logger.info(f"begin derive")


        shares = await self.pk_shares_passive[index].get()

        # self.benchmark_logger.info(f"get {index} keys")

        pk_shares, blinding_shares_group =  loads(shares)

        # 步骤 11: 计算 b 维挑战向量 r
        r=[]
        base_data = dumps(pk_shares)
        for i in range(self.batch_size):
            data = base_data + i.to_bytes(2, 'big')
            r.append(self.ZR.hash(data))

        # 步骤 13: 计算 v_j(i) = (r || 1) . [h_j]i
        r_extended = r + [self.ZR(1)]
        my_v_j_values = []
        for j in range(self.num_hj):
            # dotprod 是 (list, list) -> scalar
            v_j_i = self.dotprod(h_j_i_vectors[j].tolist(), r_extended)
            my_v_j_values.append(v_j_i)

        # 步骤 14: 多播 v_j(i) 值给所有节点
        vitag = ADKGMsgType.vi + 'p' + str(index)
        visend, virecv = self.get_send(vitag), self.subscribe_recv(vitag)
        for i in range(self.n):
            visend(i, dumps(my_v_j_values))

        collected_v_j = []
        while len(collected_v_j) < self.t + 1:
            sender, msg = await virecv()
            v_j_from_sender = loads(msg)
            collected_v_j.append((sender + 1, v_j_from_sender))

        # 对每个 j 插值得到 v_j(x) 多项式
        v_j_polys = []
        for j in range(self.num_hj):
            points = []
            for sender_id, v_j_list in collected_v_j:
                points.append([sender_id, v_j_list[j]])
            poly = self.poly.interpolate(points)
            v_j_polys.append(poly)

        # self.benchmark_logger.info(f"get v poly")

        # --- Phase #4: public keys derivation ---

        # 步骤 18: 计算 v(x) = v_0(x) + x*v_1(x) + ...
        #v_poly = self.poly.zero()
        v_poly = self.poly([self.ZR(0)])
        for j in range(self.num_hj):
            monomial_coeffs = [self.ZR(0)] * (j + 1)
            monomial_coeffs[j] = self.ZR(1)
            monomial = self.poly(monomial_coeffs)
            term = v_j_polys[j] * monomial
            v_poly = v_poly + term

        # 步骤 19 & 20: 验证并收集有效的公钥份额

        nu=index
       
        eval_point = nu + 1

        # v(ν)G
        lhs = self.g ** v_poly(eval_point)

        # r * pk_ν + e_ν
        pk_nu_vector = pk_shares
        e_nu = blinding_shares_group
        bases = pk_nu_vector + [e_nu]
        exponents = r + [self.ZR(1)]
        rhs = self.multiexp(bases, exponents)

        # self.benchmark_logger.info(f"lhs: {lhs}, rhs: {rhs}")

        if lhs == rhs:
            return pk_nu_vector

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

        for i in range(self.n):
            self.rbctag_4[i] = ADKGMsgType.RBC + 'mal' + str(i)  # (R, msg)
            self.rbcsend_4[i] = self.get_send(self.rbctag_4[i])
            self.rbcrecv_4[i] = self.subscribe_recv(self.rbctag_4[i])


        rbc_outputs_4 = [asyncio.Queue() for _ in range(self.n)]
        self.rbc_tasks_4 = [None] * self.n
        for i in range(self.n):
            if i != self.my_id:
                self.rbc_tasks_4[i] = asyncio.create_task(
                    optqrbc(
                        self.rbctag_4[i],
                        self.my_id,
                        range(self.n),
                        self.t,
                        i,
                        predicate,
                        None,
                        rbc_outputs_4[i].put_nowait,
                        self.rbcsend_4[i],
                        self.rbcrecv_4[i]
                    ))
                self.rbc_tasks_4[i].add_done_callback(print_exception_callback)

        rbc_outputs_passive =  [[asyncio.Queue() for _ in range(self.n)]
                                for _ in range(self.t + 1)]
        for i in range(self.n):
            for k in range(self.t+1):
                self.rbctag_passive_list[k][i] = ADKGMsgType.RBC + 'p' + str(i) + 'p' + str(k)  # (R, msg)
                self.rbcsend_passive_list[k][i] = self.get_send(self.rbctag_passive_list[k][i])
                self.rbcrecv_passive_list[k][i] = self.subscribe_recv(self.rbctag_passive_list[k][i])
             
            for k in range(self.t+1):
                if i != self.my_id:
                    asyncio.create_task(
                    optqrbc(
                        self.rbctag_passive_list[k][i],
                        self.my_id,
                        range(self.n),
                        self.t,
                        i,
                        predicate,
                        None,
                        rbc_outputs_passive[k][i].put_nowait,
                        self.rbcsend_passive_list[k][i],
                        self.rbcrecv_passive_list[k][i],
                    )).add_done_callback(print_exception_callback)


        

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

        self.aba_inputs_passive = [[asyncio.Queue() for _ in range(self.n)] for _ in range(self.t+1)]
        self.aba_outputs_passive = [[asyncio.Queue() for _ in range(self.n)] for _ in range(self.t+1)]
        self.aba_tasks_passive = [[None for _ in range(self.n)] for _ in range(self.t+1)]
        self.coin_keys_passive = [[asyncio.Queue() for _ in range(self.n)] for _ in range(self.t+1)]
        for i in range(self.n):
            for k in range(self.t+1):
                self.abatag_passive_list[k][i] = ADKGMsgType.ABA + 'p' + str(i) + 'p' + str(k)  # (B, msg)
                self.abasend_passive_list[k][i] = self.get_send(self.abatag_passive_list[k][i])
                self.abarecv_passive_list[k][i] = self.subscribe_recv(self.abatag_passive_list[k][i])

                def make_bcast(k,i):
                    def bcast(o):
                        for j in range(self.n):
                            self.abasend_passive_list[k][i](j, o)
                    return bcast

                self.aba_tasks_passive[k][i] = asyncio.create_task(
                    tylerba(
                        self.abatag_passive_list[k][i],
                        self.my_id,
                        self.n,
                        self.t,
                        self.coin_keys_passive[k][i].get,
                        self.aba_inputs_passive[k][i].get,
                        self.aba_outputs_passive[k][i].put_nowait,
                        make_bcast(k,i),
                        self.abarecv_passive_list[k][i],
                    )
                )
                self.aba_tasks_passive[k][i].add_done_callback(print_exception_callback)



        # --- Phase #1: high-threshold private key generation ---
        acss_outputs = {}
        acss_signal = asyncio.Event()

        acss_start_time = time.time()

        values = [self.ZR.rand() for _ in range(self.sc)]
        logging.debug(f"Node-{self.my_id}: ACSS begin")
        self.acss_task = asyncio.create_task(self.acss_step(acss_outputs, values, acss_signal))
        self.acss_task.add_done_callback(print_exception_callback)
        await acss_signal.wait()
        acss_signal.clear()

        acss_time = time.time() - acss_start_time
        self.benchmark_logger.info(f"ACSS time: {(acss_time)}")
        logging.debug(f"Node-{self.my_id}: ACSS outputs")

        key_proposal = list(acss_outputs.keys())
        create_acs_task = asyncio.create_task(self.agreement(key_proposal, acss_outputs, acss_signal, rbc_outputs_1))
        acs, key_task, work_tasks = await create_acs_task
        await acs

        pk_shares_self, sk_shares, b_shares_group_self, b_shares, h_j_vectors = await key_task

        await asyncio.gather(*work_tasks)

        # self.benchmark_logger.info(f"123")

        # --- Phase #2: group element locking ---
        logging.debug(f"Node-{self.my_id}: Phase 2 Start - Locking group elements")

        self.pk_shares_passive = [asyncio.Queue() for _ in range(self.n)]
        rbc_step_outputs = {}
        rbc_signal = asyncio.Event()
        rbc_signal_single = asyncio.Event()
        self.rbc_wait_tasks = None
        self.rbc_task = asyncio.create_task(self.rbc_step(rbc_step_outputs, pk_shares_self, b_shares_group_self, rbc_signal, rbc_outputs_3, rbc_signal_single))
        self.rbc_task.add_done_callback(print_exception_callback)
        await rbc_signal.wait()
        rbc_signal.clear()
        logging.debug(f"Node-{self.my_id}: RBC outputs")
        key_proposal = list(rbc_step_outputs.keys())
        # self.benchmark_logger.info(f"{key_proposal}")


        create_rbc_task = asyncio.create_task(self.agreement_rbc(key_proposal, rbc_step_outputs, rbc_signal, rbc_outputs_2))
        create_rbc_task.add_done_callback(print_exception_callback)
        acs, key_task, work_tasks = await create_rbc_task

        await acs
        output = await key_task
        await asyncio.gather(*work_tasks)

        # self.rbc_task.cancel()

        # self.benchmark_logger.info(f"456")



        pk_shares, b_shares_group, mvba_rbc_set = output


        # --- Phase #3 & #4: script generation and public key derivation ---
        logging.debug(f"Node-{self.my_id}: Phase 3 & 4 Start - Deriving final public key")

        pk_derive_task = asyncio.create_task(self.pk_derive(h_j_vectors, pk_shares, b_shares_group, 0))

        pk = await pk_derive_task


        self.benchmark_logger.info(f"happy path output")


        # passive path runtime, PoC implementation for runtime and bandwidth evaluation

        happy_path_time = time.time() - start_time

        self.benchmark_logger.info(f"passive path initialization")

        missing = set(range(self.n)) - mvba_rbc_set

        self.benchmark_logger.info(f"missing = {missing}")

        tasks_passive = [
            asyncio.create_task(
                self.pk_derive_passive(h_j_vectors, i)
            )
            for i in list(missing)
        ]

        for task in tasks_passive:
            task.add_done_callback(print_exception_callback)

        async def _as_completed_iter(tasks):
            for t in asyncio.as_completed(tasks):
                yield t

        target_done = math.ceil(0.9 * self.n)
        done_results = []
        completed_count = self.n-self.t
        # try:
            # 如果需要区分成功/失败，这里可以 try/except
        async for finished in _as_completed_iter(tasks_passive):
            try:
                res = await finished
                done_results.append(res)
            except Exception as e:
                # 失败是否计入完成数，按需决定；这里不计入结果但计入完成进度
                pass
            finally:
                completed_count += 1
                self.benchmark_logger.info(f"completed_count = {completed_count}")
                if completed_count >= target_done-1:
                    self.benchmark_logger.info(f"passive done")
                    break
        # finally:
        #     # 取消剩余任务（如不想取消，可移除该段）
        #     for t in tasks_passive:
        #         if not t.done():
        #             t.cancel()
        #     await asyncio.gather(*tasks_passive, return_exceptions=True)
        
        adkg_time = time.time() - start_time
        logging.debug(f"Node-{self.my_id}: pk output, pk = {pk}")
        logging.info(f"ADKG finished! Node {self.my_id}, time: {adkg_time} (seconds)")
        self.benchmark_logger.info("ADKG time: %f", adkg_time)
        self.benchmark_logger.info(f"happy path time: {happy_path_time}")
        self.output_queue.put_nowait((values, self.mks, pk, sk_shares))