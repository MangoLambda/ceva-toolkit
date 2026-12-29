// Reference schedule, same outputs as iq.s.
enc_vlbf(1, "vps0")
enc_va_vmpyxp(0, 1, 2, conj=True)
VB.vadd16{8op} vi0[0], vi1[0], vi3[0]
halt
