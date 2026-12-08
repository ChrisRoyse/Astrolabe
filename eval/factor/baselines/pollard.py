import sys, math, random
def rho(n):
    if n % 2 == 0: return 2
    while True:
        x = random.randrange(2, n); y = x; c = random.randrange(1, n); d = 1
        while d == 1:
            x = (x*x + c) % n
            y = (y*y + c) % n; y = (y*y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n: return d
n = int(sys.argv[1])
for p in range(2, 100000):
    if n % p == 0: print(p); sys.exit()
d = rho(n)
print(d if 1 < d < n else "")
