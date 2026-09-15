str = bytearray(b"THMctf-L4\x00")
i = 0
while i <= 9:
    #i = i + 1
    str[i] ^= 7
    i += 1

print(str)


i = 0
str2 = bytearray(b"")
while i <= 23:
    v1 = str[i] + i
    i += 1
