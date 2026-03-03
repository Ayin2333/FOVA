from math import gcd
import hashlib, hmac, pickle



user_number = 10
# Uniformly generated common_key. Set to constant as an example.
common_key = 196429268551899390636500394405934522391
max_iteration = 1
vector_size = 10

preprocess_r = []
preprocess_r_power_N = []

# pk correspond to the common_key
pk_n = 86530300473620579804951993409655640717674485381740241978868829555251447198601
pk_nsquare = 7487492900055061937709328565449950995703466233675423967647724469764219175976223769495021269914926063045250108604736804223350353685952232598794290736357201

def int_to_bytes(n: int, length:int = None) -> bytes:
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')

def prf_to_group(key: int, message: str, N: int) -> int:
    key_bytes = int_to_bytes(key)
    message_bytes = message.encode('utf-8')

    # Initial HMAC
    digest = hmac.new(key_bytes, message_bytes, hashlib.sha256).digest()
    candidate = int.from_bytes(digest, 'big')

    # Ensure output is in Z_N^*
    while True:
        result = candidate % N
        if result > 0 and gcd(result, N) == 1:
            return result
        # Retry with salted hash
        digest = hashlib.sha256(digest + b'salt').digest()
        candidate = int.from_bytes(digest, 'big')


for user_id in range(1, user_number + 1):
        r_list_userid = [] 
        r_power_N_list_userid = []
        for iteration in range(1, max_iteration + 1):
            r_list_iteration = []
            r_power_N_list_iteration = []
            for x_id in range(vector_size):
                r_message = f"{user_id}|{iteration}|{x_id}"
                r = prf_to_group(common_key, r_message, pk_n)
                r_list_iteration.append(r)
                r_power_N = pow(r, pk_n, pk_nsquare)
                r_power_N_list_iteration.append(r_power_N)
            r_list_userid.append(r_list_iteration)
            r_power_N_list_userid.append(r_power_N_list_iteration)
        preprocess_r.append(r_list_userid)
        preprocess_r_power_N.append(r_power_N_list_userid)

# 保存 preprocess_r
with open("preprocess_r.pkl", "wb") as f:
    pickle.dump(preprocess_r, f)

# 保存 preprocess_r_power_N
with open("preprocess_r_power_N.pkl", "wb") as f:
    pickle.dump(preprocess_r_power_N, f)