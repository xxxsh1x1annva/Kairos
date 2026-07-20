import asyncio
from collections import defaultdict
import re
from Kairos.crypto.polynomial import polynomials_over, get_omega
from Kairos.crypto.polynomial_bi import polynomials_over_bi
from Kairos.crypto.symmetric_crypto import SymmetricCrypto
from Kairos.util.misc import wrap_send, subscribe_recv
from Kairos.distribute.smd_ss24 import SMD_SS24
from Kairos.distribute.optqrbc import optqrbc
from Kairos.util.serilization import Serial
from Kairos.distribute.encode import encode, decode, merkle_tree, get_merkle_branch, hash, merkle_verify, hash_to_field
from Kairos.util.serializer import serialize as dumps, deserialize as loads
from Kairos.distribute.tylerba import tylerba
from Kairos.distribute.tylerba_beacon import tylerba as tylerba_new
from Kairos.util.poly_misc import interpolate_g1_at_x
import logging
import time
from math import ceil
import numpy as np
from Kairos.util.misc import print_exception_callback
from Kairos.util.bitmap import Bitmap
from pypairing import ZR, G1


from Kairos.protocol.GoSSamer.GoSSamer_acss_rust import Gossamer_acss, BadDealer
# logger = logging.getLogger(__name__)
# logger.setLevel(logging.DEBUG)

class ADKGMsgType:
    ACSS = "ACSS"
    RBC = "RBC"
    ABA = "ABA"
    PREKEY = "P"
    KEY = "K"
    SEED = "S"
    SCRIPTSHARE = "SCS"
    SCRIPT = "SC"
    H = "H"
    vi = "V"  # 用于 Phase 3, 对应算法中的 v_j(i)
    Fvi = "F"

class Gossamer_dpss:
    def __init__(self, old_committee, new_committee, my_id, send, recv, field, batch_size, curve_params, g, high_threshold=None, fault=False):
        #init
        self.old_com, self.new_com, self.my_id = old_committee, new_committee, my_id
        self.batch_size = batch_size
        self.batch_size_low = (batch_size+1)*(self.new_com['t']+1)
        self.batch_size_rand = ceil(self.batch_size_low / (len(self.old_com['ids']) - (2 * self.old_com['t'])))
        self.batch_size_rand_pad = self.batch_size_rand + 1 + ((self.batch_size_rand + 1) % (self.old_com['t'] + 1))
    
        
        self.sessionvars = {}

        self.field = field
        self.shares = None

        self.serial = Serial(self.field)

        self.poly = polynomials_over(self.field)

        # Create a mechanism to split the `recv` channels based on `tag`
        self.subscribe_recv_task, self.subscribe_recv = subscribe_recv(recv)

        self.ZR, self.G1, self.multiexp, self.dotprod = curve_params
        self.g=g


        # Create a mechanism to split the `send` channels based on `tag`
        def _send(tag):
            return wrap_send(tag, send)

        self.get_send = _send


        if my_id in new_committee['ids']:
            self.output_queue = asyncio.Queue()
            self.acss_outputs = {}
            self.acss_signal = asyncio.Event()

        if my_id in old_committee['ids']:
            self.output_signal = asyncio.Event()
            

        self.logger = logging.LoggerAdapter(
            logging.getLogger(f'In DPSS: Node-[{self.my_id}]'), {'prefix': f'Node-[{self.my_id}]'}
        )
        self.logger.setLevel(logging.INFO)

        self.benchmark_logger = logging.LoggerAdapter(
            logging.getLogger("benchmark_logger"), {"node_id": self.my_id}
        )

        self.acss_tasks = []
        self.tasks = []

        self.logger.debug(f"batch size = {self.batch_size}, batch_size_rand={self.batch_size_rand}, self.batch_size_rand_pad={self.batch_size_rand_pad}")

        self.high_threshold = high_threshold

        self.fault = fault


        self.rbctag_1 = {}
        self.rbctag_2 = {}
        self.rbctag_3 = {}

        self.rbcsend_1 = {}
        self.rbcsend_2 = {}
        self.rbcsend_3 = {}

        self.rbcrecv_1 = {}
        self.rbcrecv_2 = {}
        self.rbcrecv_3 = {}

        self.abatag_1 = {}
        self.abatag_2 = {}

        self.abasend_1 = {}
        self.abasend_2 = {}

        self.abarecv_1 = {}
        self.abarecv_2 = {}




    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        return self
    
    def kill(self):
        try:
            self.subscribe_recv_task.cancel()
            for task in self.acss_tasks:
                task.cancel()
            self.task.cancel()
        except Exception:
            logging.info("ADPSS task finished")
        
    

    async def derive_key(self, acss_outputs, acss_signal, rbc_values, rbc_signal, com):
        await rbc_signal.wait()
        rbc_signal.clear()

        self.mks = set() # master key set
        for ks in  rbc_values:
            if ks is not None:
                self.mks = self.mks.union(set(list(ks)))
                if len(self.mks) >= com['n'] - com['t']:
                    break

        for id in self.mks:
            while id not in acss_outputs.keys():
                await acss_signal.wait()
                acss_signal.clear()
        
        return self.mks
    
    async def commonsubset(self, rbc_out, acss_outputs, acss_signal, rbc_signal, rbc_values, coin_keys, aba_in, aba_out, com):
        assert len(rbc_out) == self.old_com['n'] + self.new_com['n']
        assert len(aba_in) == self.old_com['n'] + self.new_com['n']
        assert len(aba_out) == self.old_com['n'] + self.new_com['n']

        aba_inputted = [False]*(self.old_com['n'] + self.new_com['n'])
        aba_values = [0]*(self.old_com['n'] + self.new_com['n'])

        async def _recv_rbc(j):
            # rbc_values[j] = await rbc_out[j]
            rbcl = await rbc_out[j].get()
            rbcb = Bitmap(self.old_com['n'] + self.new_com['n'], rbcl)
            rbc_values[j] = []
            for i in com['ids']:
                if rbcb.get_bit(i):
                    rbc_values[j].append(i)
                    
            if not aba_inputted[j]:
                aba_inputted[j] = True
                aba_in[j](1)
            
            subset = True
            while True:
                acss_signal.clear()
                for k in rbc_values[j]:
                    if k not in acss_outputs.keys():
                        subset = False
                if subset:
                    coin_keys[j]((acss_outputs, rbc_values[j]))
                    return
                await acss_signal.wait()

        r_threads = [asyncio.create_task(_recv_rbc(j)) for j in com['ids']]
        

        async def _recv_aba(j):
            aba_values[j] = await aba_out[j]()  # May block

            if sum(aba_values) >= 1:
                # Provide 0 to all other aba
                for k in com['ids']:
                    if not aba_inputted[k]:
                        aba_inputted[k] = True
                        aba_in[k](0)
        
        await asyncio.gather(*[asyncio.create_task(_recv_aba(j)) for j in com['ids']])
        # assert sum(aba_values) >= self.n - self.t  # Must have at least N-f committed
        assert sum(aba_values) >= 1  # Must have at least N-f committed

        # Wait for the corresponding broadcasts
        for j in com['ids']:
            if aba_values[j]:
                await r_threads[j]
                assert rbc_values[j] is not None
            else:
                r_threads[j].cancel()
                rbc_values[j] = None

        rbc_signal.set()
    
    async def agreement(self, key_proposal, acss_outputs, acss_signal, com):
        n_2com = self.old_com['n'] + self.new_com['n']
        aba_inputs = [asyncio.Queue() for _ in range(n_2com)]
        aba_outputs = [asyncio.Queue() for _ in range(n_2com)]
        rbc_outputs = [asyncio.Queue() for _ in range(n_2com)]
        
        coin_keys = [asyncio.Queue() for _ in range(n_2com)]

        async def predicate(_key_proposal):
            kp = Bitmap(self.old_com['n'] + self.new_com['n'], _key_proposal)
            kpl = []
            for ii in com['ids']:
                if kp.get_bit(ii):
                    kpl.append(ii)
            if len(kpl) < com['n'] - com['t']:
                return False
        
            while True:
                subset = True
                for kk in kpl:
                    if kk not in acss_outputs.keys():
                        subset = False
                if subset:
                    acss_signal.clear()    
                    return True
                acss_signal.clear()
                await acss_signal.wait()

        async def _setup(j):
            
            # starting RBC
            rbctag = f'{ADKGMsgType.RBC}-{str(j)}' # (R, msg)
            rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)

            rbc_input = None
            if j == self.my_id: 
                riv = Bitmap(self.old_com['n'] + self.new_com['n'])
                for k in key_proposal: 
                    riv.set_bit(k)
                rbc_input = bytes(riv.array)

            self.logger.debug(f'begin mvba, tag = {rbctag}')
 
            asyncio.create_task(
                optqrbc(
                    rbctag,
                    self.my_id,
                    com['ids'],
                    com['t'],
                    j,
                    predicate,
                    rbc_input,
                    rbc_outputs[j].put_nowait,
                    rbcsend,
                    rbcrecv
                )
            )

            abatag = ADKGMsgType.ABA + str(j) # (B, msg)
            # abatag = j # (B, msg)
            abasend, abarecv =  self.get_send(abatag), self.subscribe_recv(abatag)

            def bcast(o):
                for i in com['ids']:
                    abasend(i, o)

            # self.logger.debug(f'begin ABA, tag = {abatag}')
                
            aba_task = asyncio.create_task(
                tylerba(
                    abatag,
                    self.my_id,
                    com['n'],
                    com['t'],
                    coin_keys[j].get,
                    aba_inputs[j].get,
                    aba_outputs[j].put_nowait,
                    bcast,
                    abarecv,
                )
            )
            return aba_task
        
        # self.logger.debug(f'begin setup')

        work_tasks = await asyncio.gather(*[_setup(j) for j in com['ids']])
        rbc_signal = asyncio.Event()
        rbc_values = [None for i in range(com['n'])]

        return (
            self.commonsubset(
                rbc_outputs,
                acss_outputs,
                acss_signal,
                rbc_signal,
                rbc_values,
                [_.put_nowait for _ in coin_keys],
                [_.put_nowait for _ in aba_inputs],
                [_.get for _ in aba_outputs],
                com
            ),
            self.derive_key(
                acss_outputs,
                acss_signal,
                rbc_values,
                rbc_signal,
                com
            ),
            work_tasks,
        )
    
    
    
    async def consistency_check(self, dpss_id, acss_id, shares, share_blind, signal, signal_event):

        output_queue = asyncio.Queue()
        committee_map = {
            True: (self.old_com, self.new_com),
            False: (self.new_com, self.old_com)
        }
        committee, committee_other = committee_map[self.my_id in self.old_com['ids']]

        cons_start = time.time()

        tag_seed = f"{dpss_id}-{acss_id}-BEACON"
        
        send, recv = self.get_send(tag_seed), self.subscribe_recv(tag_seed)
        send(committee['beacon_dealer_id'], "req")

        self.logger.debug(f"send beacon request to dealer {committee['beacon_dealer_id']}")

        sender, seed = await recv()
        self.logger.debug(f"got beacon value {seed}")

        tag = f"{dpss_id}-{acss_id}-CON"
        send, recv = self.get_send(tag), self.subscribe_recv(tag)

        for i in committee_other['ids']:
            send(
                i,
                (
                    ADKGMsgType.SEED,
                    seed
                )
            )

        


        seed2_set = set()
        seed2_counter = defaultdict(lambda: 0)
        script_shares = []
        script2_set = set()
        script2_counter = defaultdict(lambda: 0)
        local_script = None
        script_recv = None
        while True:
            sender, msg = await recv()

            if script_recv is not None and local_script is not None:
                if script_recv == local_script:
                    signal.set()
                    signal_event.set()
                    self.logger.debug(f'consistency verification pass, sid = {tag}')
                    return True
                else:
                    self.logger.error(f'consistency verification fail, script = {local_script}, script2_msg = {script2_msg}, acss dealer = {acss_id}')
                    return False

            if msg[0] == ADKGMsgType.SEED:
                if sender in seed2_set:
                    continue
                seed2_set.add(sender)

                seed2 = msg[1]
                seed2_counter[str(seed2)] += 1

                if seed2_counter[str(seed2)] == committee_other['t'] + 1:
                    self.logger.debug(f'collect enough beacon {seed2} from another committee, sid = {tag}')
                    # self.logger.info(f'beacon collect time {time.time() - cons_start}')
                    # generate challenge
                    
                    challenge = []

                    if self.my_id in self.old_com['ids']:
                        prefix = (seed, seed2)
                    else:
                        prefix = (seed2, seed)

                    for i in range(len(shares)):
                        data = b''.join([str(prefix[0]).encode(), str(prefix[1]).encode(), str(i).encode()])
                        challenge.append(self.field.hash(data))

                    self.logger.debug(f"consistency check: challenge={challenge}, sid = {tag}, shares={shares}")

                    # generate and distribute script share

                    wi = share_blind
                    for i in range(len(shares)):
                        wi = wi + shares[i] * challenge[i]

                    self.logger.debug(f"consistency check: wi={wi}, sid = {tag}")
                    
                    for i in committee['ids']:
                        send(
                            i,
                            (
                                ADKGMsgType.SCRIPTSHARE,
                                wi
                            )
                        )

            elif msg[0] == ADKGMsgType.SCRIPTSHARE:
                if sender in self.new_com['ids']:
                    script_shares.append([self.new_com['ids'].index(sender) + 1, msg[1]])
                else:
                    script_shares.append([sender + 1, msg[1]])
                self.logger.debug(f"script shares = {script_shares}")

                if len(script_shares) == committee['t'] + 1:
                    script = self.poly.interpolate_at(script_shares, 0)
                    local_script = script
                    self.logger.debug(f"calculate local script = {script}, acss dealer = {acss_id}")
                    # TODO: Implement the fallback path

                    for i in committee_other['ids']:
                        send(
                            i,
                            (
                                ADKGMsgType.SCRIPT,
                                script
                            )
                        )

            elif msg[0] == ADKGMsgType.SCRIPT:
                if sender in script2_set:
                    self.logger.error(f"[{tag}] Redundant script2")
                    continue
                script2_set.add(sender)

                script2_msg = msg[1]
                script2_counter[str(script2_msg)] += 1

                if script2_counter[str(script2_msg)] >= committee_other['t'] + 1:
                    script_recv = script2_msg
                    
    
    async def acss_step_old(self, dpss_id, values, outputs, signal):

        if self.my_id in self.old_com['ids']:

            tag_acss_old = f"{dpss_id}-OLDCOM-ACSS"
            acss_send_old, acss_recv_old = self.get_send(tag_acss_old), self.subscribe_recv(tag_acss_old)

            if self.fault and self.my_id < self.old_com['t']:
                acss_old = BadDealer(
                    self.old_com['n'],
                    self.old_com['t'],
                    self.my_id,
                    acss_send_old,
                    acss_recv_old,
                    self.field,
                    None,
                    self.old_com['ids'],
                    self.batch_size_rand_pad
                )
            else:
                acss_old = Gossamer_acss(
                    self.old_com['n'],
                    self.old_com['t'],
                    self.my_id,
                    acss_send_old,
                    acss_recv_old,
                    self.field,
                    None,
                    self.old_com['ids'],
                    self.batch_size_rand_pad
                )
            
            task_acss_old = [] 
            for i in self.old_com['ids']:
                if i == self.my_id:
                    _task_acss_old = asyncio.create_task(acss_old.acss(0, values=values))
                else:
                    _task_acss_old = asyncio.create_task(acss_old.acss(0, dealer_id=i))
                _task_acss_old.add_done_callback(print_exception_callback)
                task_acss_old.append(_task_acss_old)
            
            self.acss_tasks.extend(task_acss_old)
            
            cons_check_task = [None] * self.old_com['n']
            con_signal_queue = [asyncio.Event() for _ in range(self.old_com['n'] + self.new_com['n'])]
            con_signal_event = asyncio.Event()


            shares_acss = None
            share_blind_acss = None
            share_get = {}
            async def process_acss_output():
                while True:
                    (dealer_id, acss_id, msg, _) = await acss_old.output_queue.get()
                    self.logger.debug(f"acss_old output = {msg}, msg[self.batch_size_rand:]={msg[self.batch_size_rand:]}, self.batch_size_rand={self.batch_size_rand}")
                    shares_acss = msg[:self.batch_size_rand]
                    share_blind_acss = msg[-1]
                    share_get[dealer_id] = {'shares': shares_acss, 'share_blind': share_blind_acss}

                    self.logger.debug(f'acss output for dealer = {dealer_id}, shares = {shares_acss}')

                    task = asyncio.create_task(self.consistency_check(
                        dpss_id, dealer_id, shares_acss, share_blind_acss, con_signal_queue[dealer_id], con_signal_event
                    ))
                    task.add_done_callback(print_exception_callback)
                    cons_check_task[dealer_id] = task
                    
                    if len(outputs) == self.old_com['n']:
                        break
            
            conscheck_time_start = time.time()

            output_task = asyncio.create_task(process_acss_output())

            while True:
                ready_count = sum(event.is_set() for event in con_signal_queue)

                if ready_count >= self.old_com['n'] - self.old_com['t']:
                    self.logger.debug(f'receive shares and check consistency from {ready_count} acss done')
                    conscheck_time_end = time.time()
                    # self.logger.info(f'consistency check time {conscheck_time_end - conscheck_time_start}')
                    for i in range(len(con_signal_queue)):
                        if con_signal_queue[i].is_set():
                            outputs[i] = share_get[i]
                    
                if len(outputs) >= self.old_com['n'] - self.old_com['t']:
                    self.logger.debug(f'receive shares from n-t acss and consistency checked, proceed')
                    signal.set()
                if len(outputs) == self.old_com['n']:
                    self.logger.debug(f'receive shares from all acss and consistency checked')
                    return

                await con_signal_event.wait()
                con_signal_event.clear()          
            
        else:
            return

    async def acss_step_new(self, dpss_id, outputs, signal, acss):

        if self.my_id in self.new_com['ids']:

            acss_recv_tasks = [asyncio.create_task(acss.acss(1, dealer_id=id)) for id in self.old_com['ids']]
            _ = [task.add_done_callback(print_exception_callback) for task in acss_recv_tasks]

            self.acss_tasks.extend(acss_recv_tasks)


            cons_check_task = [None] * self.new_com['n']
            con_signal_queue = [asyncio.Event() for _ in range(self.old_com['n'] + self.new_com['n'])]
            con_signal_event = asyncio.Event()
            share_get = {}

            async def process_acss_output():
                while True:
                    (dealer_id, acss_id, msg, _) = await acss.output_queue.get()

                    shares_acss = msg[:self.batch_size_rand]
                    share_blind_acss = msg[-1]
                    share_get[dealer_id] = {'shares': shares_acss, 'share_blind': share_blind_acss}

                    self.logger.debug(f'acss output for dealer = {dealer_id}, shares = {shares_acss}')

                    task = asyncio.create_task(self.consistency_check(
                        dpss_id, dealer_id, shares_acss, share_blind_acss, con_signal_queue[dealer_id], con_signal_event
                    ))
                    task.add_done_callback(print_exception_callback)
                    cons_check_task[dealer_id] = task
                    
                    if len(outputs) == self.new_com['n']:
                        break

            output_task = asyncio.create_task(process_acss_output())

            while True:
                ready_count = sum(event.is_set() for event in con_signal_queue)
                if ready_count >= self.old_com['n'] - self.old_com['t']:
                    self.logger.debug(f'receive shares and check consistency from {ready_count} acss done')
                    for i in range(len(con_signal_queue)):
                        if con_signal_queue[i].is_set():
                            outputs[self.old_com['ids'][i]] = share_get[i]
                    
                if len(outputs) >= self.old_com['n'] - self.old_com['t']:
                    self.logger.debug(f'receive shares from n-t acss and consistency checked, proceed')
                    signal.set()
                if len(outputs) == self.old_com['n']:
                    self.logger.debug(f'receive shares from all acss and consistency checked')
                    return

                await con_signal_event.wait()
                con_signal_event.clear()
    
    async def _mask_distribute(self, shares, dpss_id, send):
        if self.my_id in self.old_com['ids']:
            # grouped shares
            group_size = self.old_com['t'] + 1
            num_groups = len(shares) // group_size

            assert len(shares) % group_size == 0, (
                f"Shares length {len(shares)} is not divisible by group size {group_size}"
            )

            grouped = [
                shares[i * group_size: (i + 1) * group_size]
                for i in range(num_groups)
            ]

            for idx, group in enumerate(grouped):
                self.logger.debug(f"group {idx}: {group}")

            # interpolate into polynomials
            polys = []
            for _shares in grouped:
                polys.append(
                    self.poly.interpolate([(x + 1, y) for x, y in enumerate(_shares)])
                )
            
            self.logger.debug(f"polys = {polys}")

            # distribute points
            tag_fij = f"{dpss_id}-DPSS-FIJ"
            send_fij, recv_fij = self.get_send(tag_fij), self.subscribe_recv(tag_fij)
            for i in self.old_com['ids']:
                send_fij(
                    i,
                    [poly(i + 1) for poly in polys]
                )
            
            self.logger.debug(f"send points to old com, tag = {tag_fij}")
            
            # collect points
            fijs_collect = []
            fij_sender_list = []
            fi0 = []
            while True:
                sender, fij_recv = await recv_fij()
                if sender in fij_sender_list:
                    self.logger.debug(f"[{tag_fij}] Redundant fij")
                fijs_collect.append((sender + 1, fij_recv))

                if len(fijs_collect) >= self.old_com['t'] + 1:
                    for i in range(len(fijs_collect[0][1])):
                        fij = []
                        for idx in range(len(fijs_collect)):
                            fij.append((fijs_collect[idx][0], fijs_collect[idx][1][i]))

                        fi0.append(self.poly.interpolate_at(fij, 0))
                    break
            
            self.logger.debug(f'fi0 = {fi0}')

            # multicast to new com
            for i in self.new_com['ids']:
                send(i, fi0)

            self.output_signal.set()

        return
    
    async def rbc_step(self, outputs, pk_shares, b_shares_group, rbc_signal, output_rbc_setp):

        async def predicate(m=None):
            return True 
        
    
        for i in self.new_com['ids']:
            if i == self.my_id:
                # rbctag = ADKGMsgType.RBC + 'step' + str(i)
                # rbcsend, rbcrecv = self.get_send(rbctag), self.subscribe_recv(rbctag)
                self.rbc_tasks_3[i] = asyncio.create_task(
                    optqrbc(
                       self.rbctag_3[i],
                        self.my_id,
                        self.new_com['ids'],
                        self.new_com['t'],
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
        tasks = [asyncio.create_task(wait_one(i, q)) for i, q in enumerate(output_rbc_setp)]  
        con = 0
        for fut in asyncio.as_completed(tasks):
            idx, item = await fut
            # self.benchmark_logger.info(f"a new {idx}-rbc done")
            outputs[idx] = item
            con += 1
            if con >= self.new_com['n'] - self.new_com['t']:
                # self.benchmark_logger.info(f"n-f rbc done")
                rbc_signal.set()
            if con == self.new_com['n']:
                return 

    async def agreement_rbc(self, key_proposal, rbc_step_outputs, rbc_step_signal, rbc_outputs):
        # aba_inputs = [asyncio.Queue() for _ in range(self.n)]
        # aba_outputs = [asyncio.Queue() for _ in range(self.n)]
        

        # coin_keys = [asyncio.Queue() for _ in range(self.n)]

        

        async def predicate(_key_proposal):
            kp = Bitmap(self.old_com['n'] + self.new_com['n'], _key_proposal)
            kpl = []
            for ii in self.new_com['ids']:
                if kp.get_bit(ii):
                    kpl.append(ii)
            if len(kpl) <= self.new_com['t']:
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
                riv = Bitmap(self.old_com['n'] + self.new_com['n'])
                for k in key_proposal:
                    riv.set_bit(k)
                rbc_input = bytes(riv.array)

                # rbc_outputs[j] =
                asyncio.create_task(
                    optqrbc(
                        self.rbctag_2[j],
                        self.my_id,
                        self.new_com['ids'],
                        self.new_com['t'],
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

        work_tasks = await asyncio.gather(*[_setup(j) for j in self.new_com['ids']])
        rbc_signal = asyncio.Event()
        rbc_values = [None for i in range(self.new_com['n']+self.old_com['n'])]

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
        assert len(rbc_out) == self.old_com['n'] + self.new_com['n']
        assert len(self.aba_inputs_2) == self.old_com['n'] + self.new_com['n']
        assert len(self.aba_outputs_2) == self.old_com['n'] + self.new_com['n']

        aba_inputted = [False] * (self.old_com['n'] + self.new_com['n'])
        aba_values = [0] * (self.old_com['n'] + self.new_com['n'])

        # self.benchmark_logger.info(f"aaa")

        async def _recv_rbc(j):
            # rbc_values[j] = await rbc_out[j]
            rbcl = await rbc_out[j].get()
            # self.benchmark_logger.info(f"rbcl[{j}]")
            rbcb = Bitmap((self.old_com['n'] + self.new_com['n']), rbcl)
            rbc_values[j] = []
            for i in self.new_com['ids']:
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
                    # self.benchmark_logger.info(f"instance {j}: subset done")
                    return
                await acss_signal.wait()

        r_threads = []
        for j in self.new_com['ids']:
            t = asyncio.create_task(_recv_rbc(j))
            t.add_done_callback(print_exception_callback)  
            r_threads.append(t)

        # self.benchmark_logger.info(f"bbb")

        async def _recv_aba(j):
            _, aba_values[j] = await self.aba_outputs_2[j].get()  # May block

            # self.benchmark_logger.info(f"aba_values[{j}]: {aba_values[j]}")

            if sum(aba_values) >= 1:
                # Provide 0 to all other aba
                for k in self.new_com['ids']:
                    if not aba_inputted[k]:
                        aba_inputted[k] = True
                        self.aba_inputs_2[k].put_nowait(0)

        await asyncio.gather(*[asyncio.create_task(_recv_aba(j)) for j in self.new_com['ids']])

        # self.benchmark_logger.info(f"aa")
        # assert sum(aba_values) >= self.n - self.t  # Must have at least N-f committed
        assert sum(aba_values) >= 1  # Must have at least N-f committed

        # self.benchmark_logger.info(f"bb")

        # Wait for the corresponding broadcasts
        for j in self.new_com['ids']:
            if aba_values[j]:
                await r_threads[self.new_com['ids'].index(j)]
                assert rbc_values[j] is not None
                # self.benchmark_logger.info(f"cc:{j}")
            else:
                r_threads[self.new_com['ids'].index(j)].cancel()
                rbc_values[j] = None

        rbc_signal.set()

    async def derive_key_rbc(self, rbc_step_outputs, rbc_step_signal, rbc_values, rbc_signal):
        await rbc_signal.wait()
        rbc_signal.clear()

        self.mks_rbc = set()  # master key set
        for ks in rbc_values:
            if ks is not None:
                self.mks_rbc = self.mks_rbc.union(set(list(ks)))
                if len(self.mks_rbc) >= self.new_com['n'] - self.new_com['t']:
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

        self.benchmark_logger.info(f"1")

        # 步骤 13: 计算 v_j(i) = (r || 1) . [h_j]i
        r_extended = r + [self.ZR(1)]
        my_v_j_values = []
        for j in range(self.num_hj):
            # dotprod 是 (list, list) -> scalar
            v_j_i = self.dotprod(h_j_i_vectors[j].tolist(), r_extended)
            my_v_j_values.append(v_j_i)
        
        self.benchmark_logger.info(f"2")

        # 步骤 14: 多播 v_j(i) 值给所有节点
        
        for i in self.new_com['ids']:
            self.visend(i, dumps(my_v_j_values))
        
        self.benchmark_logger.info(f"3")

        collected_v_j = []
        while len(collected_v_j) < self.high_threshold  + 1:
            sender, msg = await self.virecv()
            
            v_j_from_sender = loads(msg)
            collected_v_j.append((sender + 1, v_j_from_sender))

            self.benchmark_logger.info(f"collected_v_j: {len(collected_v_j)}")
        
        self.benchmark_logger.info(f"4")

        # 对每个 j 插值得到 v_j(x) 多项式
        v_j_polys = []
        for j in range(self.num_hj):
            points = []
            for sender_id, v_j_list in collected_v_j:
                points.append([sender_id, v_j_list[j]])
            poly = self.poly.interpolate(points)
            v_j_polys.append(poly)
        
        self.benchmark_logger.info(f"5")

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
        
        self.benchmark_logger.info(f"6")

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
            
        self.benchmark_logger.info(f"7")

        # 步骤 21: 检查是否有足够的有效份额
        if len(Q_pk) < self.high_threshold + 1:
            logging.error(
                f"Node {self.my_id}: Not enough valid shares to reconstruct public key. Needed {self.high_threshold + 1}, got {len(Q_pk)}")
            return None
        
        self.benchmark_logger.info(f"8")

        # 步骤 22 & 23: 插值得到最终的公钥
        final_pks = []
        nodes_to_use = sorted(list(Q_pk.keys()))[:self.high_threshold + 1]

        # 对 b 个密钥中的每一个进行插值
        for k in range(self.batch_size):
            interpolation_points = []
            for node_id in nodes_to_use:
                point = [node_id + 1, Q_pk[node_id][k]]
                interpolation_points.append(point)

            # 插值 H_k(x) 并在 x=0 处求值得到最终公钥 pk_k
            pk_k = interpolate_g1_at_x(interpolation_points, 0, self.G1, self.ZR)
            final_pks.append(pk_k)

        self.benchmark_logger.info(f"9")

        return final_pks  
    
    async def adpss(self, dpss_id, shares=None):

        # self.benchmark_logger.info(f"init")

        self.vitag = ADKGMsgType.vi
        self.visend, self.virecv = self.get_send(self.vitag), self.subscribe_recv(self.vitag)

        async def predicate(m=None):
            return True 

        for i in range(self.new_com['n']+self.old_com['n']):
            self.rbctag_3[i] = ADKGMsgType.RBC + 'step' + str(i)  # (R, msg)
            self.rbcsend_3[i] = self.get_send(self.rbctag_3[i])
            self.rbcrecv_3[i] = self.subscribe_recv(self.rbctag_3[i])


        rbc_outputs_3 = [asyncio.Queue() for _ in range(self.new_com['n']+self.old_com['n'])]
        self.rbc_tasks_3 = [None] * (self.new_com['n']+self.old_com['n'])
        

        for i in range(self.new_com['n']+self.old_com['n']):
            self.rbctag_2[i] = ADKGMsgType.RBC + 'mvbar' + str(i)  # (R, msg)
            self.rbcsend_2[i] = self.get_send(self.rbctag_2[i])
            self.rbcrecv_2[i] = self.subscribe_recv(self.rbctag_2[i])


        rbc_outputs_2 = [asyncio.Queue() for _ in range(self.new_com['n']+self.old_com['n'])]
        self.rbc_tasks_2 = [None] * (self.new_com['n']+self.old_com['n'])
        for i in self.new_com['ids']:
            if i != self.my_id:
                self.rbc_tasks_2[i] = asyncio.create_task(
                    optqrbc(
                        self.rbctag_2[i],
                        self.my_id,
                        self.new_com['ids'],
                        self.new_com['t'],
                        i,
                        predicate,
                        None,
                        rbc_outputs_2[i].put_nowait,
                        self.rbcsend_2[i],
                        self.rbcrecv_2[i]
                    ))
                self.rbc_tasks_2[i].add_done_callback(print_exception_callback)

        for i in self.new_com['ids']:
            if i != self.my_id:
                self.rbc_tasks_3[i] = asyncio.create_task(
                    optqrbc(
                        self.rbctag_3[i],
                        self.my_id,
                        self.new_com['ids'],
                        self.new_com['t'],
                        i,
                        predicate,
                        None,
                        rbc_outputs_3[i].put_nowait,
                        self.rbcsend_3[i],
                        self.rbcrecv_3[i]
                    ))
                self.rbc_tasks_3[i].add_done_callback(print_exception_callback)

        self.aba_inputs_2 = [asyncio.Queue() for _ in range(self.old_com['n'] + self.new_com['n'])]
        self.aba_outputs_2 = [asyncio.Queue() for _ in range(self.old_com['n'] + self.new_com['n'])]
        self.aba_tasks_2 = [None] * (self.old_com['n'] + self.new_com['n'])
        self.coin_keys_2 = [asyncio.Queue() for _ in range(self.old_com['n'] + self.new_com['n'])]
        for i in self.new_com['ids']:
            self.abatag_2[i] = ADKGMsgType.ABA + 'r' + str(i)  # (B, msg)
            self.abasend_2[i] = self.get_send(self.abatag_2[i])
            self.abarecv_2[i] = self.subscribe_recv(self.abatag_2[i])

            def make_bcast(i):
                def bcast(o):
                    for j in self.new_com['ids']:
                        self.abasend_2[i](j, o)
                return bcast

            self.aba_tasks_2[i] = asyncio.create_task(
                tylerba_new(
                    self.abatag_2[i],
                    self.my_id,
                    self.new_com['ids'],
                    self.new_com['t'],
                    None,
                    self.aba_inputs_2[i].get,
                    self.aba_outputs_2[i].put_nowait,
                    make_bcast(i),
                    self.abarecv_2[i],
                )
            )
            self.aba_tasks_2[i].add_done_callback(print_exception_callback)

        # self.benchmark_logger.info(f"adpss start")

        dpss_start_time = time.time()

        # initialize new com acss

        tag_acss = f"{dpss_id}-NEWCOM-ACSS"
        acss_send, acss_recv = self.get_send(tag_acss), self.subscribe_recv(tag_acss)

        if self.fault and self.my_id < self.old_com['t']:
            acss = BadDealer(
                self.new_com['n'],
            self.new_com['t'],
            self.my_id,
            acss_send,
            acss_recv,
            self.field,
            None,
            self.new_com['ids'],
            self.batch_size_rand_pad
        )
        else:   
            acss = Gossamer_acss(
                self.new_com['n'],
                self.new_com['t'],
                self.my_id,
                acss_send,
                acss_recv,
                self.field,
                None,
                self.new_com['ids'],
                self.batch_size_rand_pad
            )

        mvba_tag = f"{dpss_id}-MVBA2OTH"
        mvba_send, mvba_recv = self.get_send(mvba_tag), self.subscribe_recv(mvba_tag)

        fi0_tag = f"{dpss_id}-FI02OTH"
        fi0_send, fi0_recv = self.get_send(fi0_tag), self.subscribe_recv(fi0_tag)

        if self.my_id in self.old_com['ids']:

            
            

            rand = [self.field.random() for _ in range(self.batch_size_rand_pad)]

            self.logger.debug(f'rand = {rand}')
            self.shares = shares

            # acss to new com
            acss_task = asyncio.create_task(acss.acss(1, values=rand, dealer_id=self.my_id))
            acss_task.add_done_callback(print_exception_callback)

            # acss to old com
            acss_outputs_old = {}
            acss_signal_old = asyncio.Event()

            acss_start_time_old = time.time()

            task_acss_old = asyncio.create_task(self.acss_step_old(dpss_id, rand, acss_outputs_old, acss_signal_old))
            task_acss_old.add_done_callback(print_exception_callback)

            

            self.task = task_acss_old

            await acss_signal_old.wait()
            acss_signal_old.clear()

            acss_time_old = time.time() - acss_start_time_old

            self.benchmark_logger.info(f"ACSS time old: {(acss_time_old)}")

            # consensus in old com, use htadkg's MVBA
            # TODO: better alternative?
            mvba_start_time_old = time.time()
            proposal = list(acss_outputs_old.keys())
            create_acs_task = asyncio.create_task(self.agreement(proposal, acss_outputs_old, acss_signal_old, self.old_com))
            acs, set_mvba_task, work_tasks = await create_acs_task
            await acs
            await asyncio.gather(*work_tasks)
            set_mvba = await set_mvba_task
            self.logger.debug(f'mvba output = {set_mvba}')

            mvba_time_old = time.time() - mvba_start_time_old
            self.benchmark_logger.info(f"MVBA time old: {(mvba_time_old)}")

            phase2_start_time = time.time()

            # multicast mvba set to new com

            for i in self.new_com['ids']:
                mvba_send(
                    i,
                    self.serial.serialize_int_set(set_mvba)
                )

            self.logger.debug(f'mvba set sent to new com, tag = {mvba_tag}')

            # get rand shares

            self.logger.debug(f'calculating rand shares, dpss_id = {dpss_id}, acss_outputs_old={acss_outputs_old}, batch_size_rand = {self.batch_size_rand}')
            rand_shares = {}

            for idx in range(self.batch_size_rand):
                rand_shares[idx] = []
                for i in list(set_mvba)[:self.old_com['n'] - self.old_com['t']]:
                    rand_shares[idx].append(acss_outputs_old[i]['shares'][idx])

            self.logger.debug(f'rand_shares = {rand_shares}')
            
            u_shares = []
            matrix = self.old_com['matrix']  # List[List[GFElement]], shape: (n-2t) x (n-t)

            for idx in range(self.batch_size_rand):
                result = np.matmul(matrix, rand_shares[idx])
                u_shares.extend(result.tolist())

            # self.benchmark_logger.info(f'u_shares = {len(u_shares)}, s_shares = {len(shares)}, type: {type(shares[0])}')

            s_add_u_shares = [x + y for x, y in zip(shares, u_shares)]
            # self.benchmark_logger.info(f's_add_u_shares = {len(s_add_u_shares)}')

            asyncio.create_task(self._mask_distribute(s_add_u_shares, dpss_id, fi0_send)).add_done_callback(print_exception_callback)

            await self.output_signal.wait()

            phase2_time = time.time() - phase2_start_time
            self.benchmark_logger.info(f"Phase2 time: {(phase2_time)}")

            dpss_time = time.time() - dpss_start_time
            self.benchmark_logger.info(f"old com DPSS time: {(dpss_time)}")

            return

        # acss to new com
        acss_outputs_new = {}
        acss_signal_new = asyncio.Event()

        acss_start_time = time.time()

        task_acss_new = asyncio.create_task(self.acss_step_new(dpss_id, acss_outputs_new, acss_signal_new, acss))
        task_acss_new.add_done_callback(print_exception_callback)

        self.task = task_acss_new

        await acss_signal_new.wait()

        acss_signal_new.clear()

        acss_time = time.time() - acss_start_time
        self.logger.debug(f'acss new com runtime = {acss_time}, acss_outputs_new.keys = {acss_outputs_new.keys()}')
        self.benchmark_logger.info(f"ACSS time new: {(acss_time)}")
        mvba_set_sender = set()
        mvba_set_collector = defaultdict(lambda: 0)
        set_mvba_new = None

        phase3_start_time = time.time()

        while True:
            sender, mvba_set_bytes = await mvba_recv()

            if sender in mvba_set_sender:
                self.logger.error(f"[{mvba_tag}] Redundant mvba set")
                continue

            mvba_set_sender.add(sender)
            mvba_set_collector[mvba_set_bytes] += 1

            if mvba_set_collector[mvba_set_bytes] >= self.new_com['t'] + 1:
                set_mvba_new = self.serial.deserialize_int_set(mvba_set_bytes)
                self.benchmark_logger.info(f'collect enough mvba set {set_mvba_new} from another committee, sid = {mvba_tag}')
                
                break

        

        # refresh shares
        fi0_sender_list = []
        fi0s_list = []
        fx0 = []
        while True:
            self.logger.debug(f'waiting for fi0 from old com, tag = {fi0_tag}')
            sender, fi0_recv_msg = await fi0_recv()
            self.logger.debug(f'receive fi0 from {sender}, fi0_recv = {fi0_recv_msg}')

            if sender in fi0_sender_list:
                self.logger.debug(f"[{fi0_tag}] Redundant fi0")
                continue

            fi0_sender_list.append(sender)
            fi0s_list.append((sender + 1, fi0_recv_msg))

            if len(fi0s_list) >= self.old_com['t'] + 1:
                self.logger.debug(f'collect enough fi0 from old com, tag = {fi0_tag}')

                
                for i in range(len(fi0s_list[0][1])):
                    fi0 = []
                    for idx in range(len(fi0s_list)):
                        fi0.append((fi0s_list[idx][0], fi0s_list[idx][1][i]))
                    fx0.append(self.poly.interpolate(fi0))

                self.logger.debug(f'fx0 = {fx0}')
                break

        
        s_add_u = []
        for _fx0 in fx0:
            for i in range(self.old_com['t'] + 1):
                s_add_u.append(_fx0(i + 1))


        

        # self.benchmark_logger.info(f"s_add_u = {len(s_add_u)}")

        rand_shares = {}
        for idx in range(self.batch_size_rand):
            rand_shares[idx] = []
            for i in list(set_mvba_new)[:self.old_com['n'] - self.old_com['t']]:
                rand_shares[idx].append(acss_outputs_new[i]['shares'][idx])
        
        u_shares = []
        matrix = self.old_com['matrix']  # List[List[GFElement]], shape: (n-2t) x (n-t)

        for idx in range(self.batch_size_rand):
            result = np.matmul(matrix, rand_shares[idx])
            u_shares.extend(result.tolist())

        # self.benchmark_logger.info(f'u_shares = {len(u_shares)}')

        # self.benchmark_logger.info(f'self.batch_size = {self.batch_size}')

        shares_new = []
        for i in range(self.batch_size_low):
            shares_new.append(s_add_u[i] - u_shares[i])

        u_i = shares_new

        self.benchmark_logger.info(f"get low threshold shares")

        # 步骤 3 & 4: 将 `[u]i` 向量划分为 `num_hj` 组，每组大小为 `size_hj`
        # 这些组即为 `[h_0]i, ..., [h_{l-t}]i`

        self.num_hj = self.new_com['t']+1
        self.size_hj = self.batch_size_low // self.num_hj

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
        

        # self.output_queue.put_nowait(shares_new)

        # self.logger.debug(f'output shares_new = {shares_new}')

        self.benchmark_logger.info(f"phase 1 finish")

        rbc_step_outputs = {}
        rbc_signal = asyncio.Event()
        self.rbc_task = asyncio.create_task(self.rbc_step(rbc_step_outputs, public_key_shares, blinding_share_group, rbc_signal, rbc_outputs_3))
        self.rbc_task.add_done_callback(print_exception_callback)
        await rbc_signal.wait()
        rbc_signal.clear()

        self.benchmark_logger.info(f"rbc step finish")
        key_proposal = list(rbc_step_outputs.keys())

        # self.benchmark_logger.info(f"key_proposal: {key_proposal}")

        create_rbc_task = asyncio.create_task(self.agreement_rbc(key_proposal, rbc_step_outputs, rbc_signal, rbc_outputs_2))
        create_rbc_task.add_done_callback(print_exception_callback)
        acs, key_task, work_tasks = await create_rbc_task

        await acs
        output = await key_task
        await asyncio.gather(*work_tasks)

        # self.benchmark_logger.info(f"456")

        pk_shares, b_shares_group, mvba_rbc_set = output

        pk_derive_task = asyncio.create_task(self.pk_derive(h_j_i_vectors, pk_shares, b_shares_group, 0))
        pk_derive_task.add_done_callback(print_exception_callback)

        pk = await pk_derive_task

        


        # phase3_time = time.time() - phase3_start_time
        # self.benchmark_logger.info(f"Phase3 time: {(phase3_time)}")

        dpss_time = time.time() - dpss_start_time
        self.benchmark_logger.info(f"new com DPSS time: {(dpss_time)}")

        self.output_queue.put_nowait((private_key_shares,pk_shares))

        return



        

        

