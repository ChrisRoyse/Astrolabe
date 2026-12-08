import sys
n = int(sys.argv[1])
if n % 2 == 0:
    print(2); sys.exit()
d = 3
while d * d <= n:
    if n % d == 0:
        print(d); sys.exit()
    d += 2
print("")  # prime: no nontrivial factor
