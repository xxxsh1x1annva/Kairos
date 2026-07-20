from honeybadgermpc.betterpairing import ZR, G1, G2, pair
from honeybadgermpc.polynomial import polynomials_over
from honeybadgermpc.proofs import MerkleTree
import pickle

#KZG's PolyCommitDL
class PolyCommitConstDL:
    def __init__(self, crs, field=ZR):
        assert len(crs) == 2
        (self.gs, self.ghats) = crs
        self.t = len(self.gs) - 1
        self.gg = pair(self.gs[0],(self.ghats[0]))
        self.field = field
        self.poly = polynomials_over(self.field)

    def commit(self, phi, aux=None):
        c = G1.identity()
        i = 0
        for item in self.gs:
            c *= item ** phi.coeffs[i]
            i += 1
        # c should equal g **(phi(alpha))
        return c

    def create_witness(self, phi, i):
        poly = polynomials_over(self.field)
        div = poly([-1 * i, 1])
        psi = (phi - poly([phi(i)])) / div
        witness = G1.identity()
        j = 0
        for item in self.gs[:-1]:
            witness *= item ** psi.coeffs[j]
            j += 1
        return witness
    
    def batch_create_witness(self, phi, aux=None, n=None, omegas=None):
        t = len(phi.coeffs) - 1
        if n is None:
            n = 3 * t + 1
        return [self.create_witness(phi, i) for i in range(1, n+1)]

    def double_batch_create_witness(self, phis, aux=None, n=None):
        t = len(phis[0].coeffs) - 1
        numpolys = len(phis)
        if n is None:
            n = 3 * t + 1
        #witnesses = [[] for _ in range(n)]
        witnesses = [ [self.create_witness(phi, i) for phi in phis] for i in range(1, n+1)]
        return witnesses



    def double_batch_create_witness_advanced(self, phis, rs=None, n=None, omegas=None, commits=None, evals=None):
        t = len(phis[0].coeffs) - 1
        if (n is None):
            n = 3*t+1

        if evals is None:
            if omegas is None:
                evals = []
                for z in range(1, n + 1):
                    evals.append([(j+1, phis[j](z)) for j in range(0, len(phis))])
            else:
                evals = []
                for z in range(0, n):
                    evals.append([(j+1, phis[j](omegas[z])) for j in range(0, len(phis))])


        tree = MerkleTree()
        for j in range(n):
            tree.append(pickle.dumps(evals[j]))
        roothash = tree.get_root_hash()

        witnesses = [[] for i in range(n)]
        for j in range(n):
            branch = tree.get_branch(j)
            witnesses[j].append(roothash)
            witnesses[j].append(branch)
        challenge = self.field.hash(pickle.dumps([roothash, self.gs]))

        poly_challenge = []
        for z in range(1, t + 2):
            if omegas is None:
                poly_challenge.append((z, self.poly.interpolate_at(evals[z-1], challenge)))
            else:
                poly_challenge.append((omegas[z-1], self.poly.interpolate_at(evals[z-1], challenge)))

        poly_challenge = self.poly.interpolate(poly_challenge)
        witnesses_2 = self.batch_create_witness(poly_challenge)
        for i in range(n):
            witnesses[i].append(witnesses_2[i])

        return witnesses

    def verify_batch_witness_advanced(self, cs, i, phis_at_i, witness):
        evals = [(j+1, phis_at_i[j]) for j in range (0, len(phis_at_i))]
        cs = [(j+1, cs[j]) for j in range(0, len(cs))]

        roothash, branch, witness_real = witness
        if not MerkleTree.verify_membership(pickle.dumps(evals), branch, roothash):
            return False
        challenge = self.field.hash(pickle.dumps([roothash, self.gs]))

        c = self.poly.interpolate_exp_at(cs, challenge)
        interpolated = self.poly.interpolate_at(evals, challenge)
        return self.verify_eval(c, i, interpolated, witness_real)
    

    def verify_eval(self, c, i, phi_at_i, witness):
        lhs = pair(c, self.ghats[0])
        rhs = (
            pair(witness, (self.ghats[1] * (self.ghats[0] ** -i)))
            * self.gg ** phi_at_i
        )
        return lhs == rhs
    
    def batch_verify_eval(self, cs, i, phis_at_i, witness, degree=None):
        out = True
        for j in range(len(phis_at_i)):
            out &= self.verify_eval(cs[j], i, phis_at_i[j], witness[j])
        return out

    def preprocess_verifier(self, level=4):
        self.gg.preprocess(level)

    def preprocess_prover(self, level=4):
        for item in self.gs:
            item.preprocess(level)


def gen_pc_const_dl_crs(t, alpha=None, g=None, ghat=None, ZR=ZR, G1=G1, G2=G2):
    nonetype = type(None)
    assert type(t) is int
    assert type(alpha) in (ZR, int, nonetype)
    assert type(g) in (G1, nonetype)
    assert type(ghat) in (G2, nonetype)
    if alpha is None:
        alpha = ZR.random()
    if g is None:
        g = G1.rand()
    if ghat is None:
        ghat = G2.rand()
    (gs, ghats) = ([], [])
    for i in range(t + 1):
        gs.append(g ** (alpha ** i))
    for i in range(2):
        ghats.append(ghat ** (alpha ** i))
    crs = [gs, ghats]
    return crs

#todo make an actual test file
if __name__ == "__main__":
    t = 5
    crs = gen_pc_const_dl_crs(t)

    field = ZR
    Poly = polynomials_over(field)
    poly1 = Poly([1, 5, 3, 15, 0, 3])
    poly2 = Poly([4, 3, 4, 5, 6, 7])
    poly_commit = PolyCommitConstDL(crs)


    c1 = poly_commit.commit(poly1)
    c2 = poly_commit.commit(poly2)
    cs = [c1, c2]
    phis = [poly1, poly2]

    # ws = poly_commit.batch_create_witness(poly1)
    ws = poly_commit.create_witness(poly1, 2)
    assert poly_commit.verify_eval(c1, 2, poly1(2), ws)

    witnesses = poly_commit.double_batch_create_witness_advanced(phis, None, None)
    assert(poly_commit.verify_batch_witness_advanced(cs, 1, [poly1(1), poly2(1)], witnesses[0]))
    print("passed")

    print("testing double batch create KZG witness without FFT")
    for i in range(0, len(witnesses)):
        phis_at_i = []
        for j in range(len(phis)):
            phis_at_i.append(phis[j](i+1))
        assert(poly_commit.verify_batch_witness_advanced(cs, i+1, phis_at_i, witnesses[i]))
    print("passed")

