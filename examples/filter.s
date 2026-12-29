// A two-tap difference over two 64-byte blocks, modulo 16 bits.
enc_vlddw(0, 0) || enc_vlddw(1, 1, unit=1)
VB.vsub16{8op} vi0[0], vi1[0], vi2[0]
enc_vstdw(2, 2)
halt
