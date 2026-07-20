import pytest

def test_divide_polynomials():

    from Kairos.crypto.field import GF
    from Kairos.crypto.elliptic_curve import Subgroup

    Field = GF(Subgroup.BLS12_381)

    Q = [19261296912289612199476797860212069949822529118239300945142093835505912475709, 30479746048480730073767114646042484382192736625992913468331618367029375905719, 45019722864011015489549490272516273673954199900938213833756080469353305888809, 20400574889316125081143284343675240028269465531790565292385394516782782804334, 1]
    E = [48629939148005538100975891289323964005086796445762507473597327798325206700647, 46148944511175785079986244930035415657638435308000551409415090873395443077736, 1]

    Q = [Field(c) for c in Q]
    E = [Field(c) for c in E]

    # 清除前导0
    def strip(poly):
        while poly and poly[-1] == Field(0):
            poly.pop()
        return poly or [Field(0)]

    Q = strip(Q[:])
    E = strip(E[:])

    if E == [Field(0)]:
        raise ZeroDivisionError("E(x) is zero polynomial")

    deg_Q = len(Q) - 1
    deg_E = len(E) - 1

    quotient = [Field(0)] * (deg_Q - deg_E + 1)
    remainder = Q[:]

    while len(remainder) >= len(E):
        lead_coeff = remainder[-1] / E[-1]
        degree_diff = len(remainder) - len(E)

        quotient[degree_diff] = lead_coeff

        for i in range(len(E)):
            remainder[degree_diff + i] -= lead_coeff * E[i]

        remainder = strip(remainder)

    print(f"quotient: {quotient}")
    print(f"remainder: {remainder}")


if __name__ == "__main__":
    quotient, remainder = test_divide_polynomials()

    print("商 P(x):", [int(c) for c in quotient])
    print("余数 R(x):", [int(c) for c in remainder])