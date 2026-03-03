from encryption import encryption,paillier
import time,pickle,random
import numpy as np
from functools import reduce


def do_sum(x1, x2):
    results = []
    for i in range(len(x1)):
        results.append(x1[i] + x2[i])
    return results

def aggregate_gradients(gradient_list):
    results = reduce(do_sum, gradient_list)
    return results


preprocess_r = []
preprocess_r_power_N = []
# Read preprocess_r
with open("preprocess_r.pkl", "rb") as f:
    preprocess_r = pickle.load(f)

# Read preprocess_r_power_N
with open("preprocess_r_power_N.pkl", "rb") as f:
    preprocess_r_power_N = pickle.load(f)


#------------ FOVA with preprocess ------------#
def Setup(security_parameter, common_key):
    return paillier.PaillierKeypair.generate_commmon_keypair(security_parameter, common_key, "Keypair Generation")

def Encryption(pk, A, user_id, iteration):
    ciphertext, shape = encryption.encrypt_matrix_batch_with_preprocess(pk,A,preprocess_r_power_N[user_id][iteration-1],batch_size=9,bit_width=13,pad_zero=2,r_max=2)
    X = [user_id, ciphertext]
    return X, shape

def Aggregation(X_list, user_number):
    id_list = []
    ciphertext_list = []
    for X in X_list:
        id_list.append(X[0])
        ciphertext_list.append(X[1])
    aggregated_ciphertext = aggregate_gradients(ciphertext_list)
    present_ids = set(id_list)
    all_ids = set(range(0, user_number))
    dropout_ids = all_ids - present_ids
    Y = [dropout_ids, aggregated_ciphertext]
    return Y

def Verification(sk, aggregated_ciphertext, shape, user_number, iteration):
    drop_ids = Y[0]
    all_ids = set(range(0, user_number))
    online_ids = all_ids - drop_ids
    aggregated_ciphertext = Y[1]

    r_power_N_values_list = []
    for x_id in range(len(aggregated_ciphertext)):
        r_power_N_values = []
        for user_id in online_ids:
            r_power_N_values.append(preprocess_r_power_N[user_id][iteration-1][x_id])
        r_power_N_values_list.append(r_power_N_values)
    
    return encryption.verify_matrix_batch_with_preprocess(sk, aggregated_ciphertext, shape, r_power_N_values_list, batch_size=9,bit_width=13,pad_zero=2,r_max=2)


#------------ Demo ------------#
if __name__ == '__main__':
    user_number = 10
    security_parameter = 128
    common_key = 196429268551899390636500394405934522391
    vector_size = 10
    dropout_rate = 0.2

    # Setup phase and gradient computation
    pk, sk = Setup(security_parameter, common_key)

    #Generate random values as inputs
    x_list = []
    for _ in range(user_number):
        x = np.random.uniform(low=-0.5, high=0.5, size=vector_size)
        x_list.append(x)

    # Encryption phase
    X_list = []
    shape_list = []
    for user_id in range(0, user_number):
        if random.random() < dropout_rate:
            continue
        time_flag = time.time()
        X, shape = Encryption(pk, x_list[user_id], user_id, 1)
        encryption_time = 1000 * (time.time() - time_flag)
        X_list.append(X)
        shape_list.append(shape)
    print(f"Encryption time: {encryption_time} ms.")


    # Aggregation phase
    time_flag = time.time()
    Y = Aggregation(X_list, user_number)
    aggregation_time = 1000 * (time.time() - time_flag)
    print(f"Aggregation time: {aggregation_time} ms.")


    # Verification phase
    time_flag = time.time()
    y = Verification(sk, Y, shape_list[0], user_number, 1)
    verification_time = 1000 * (time.time() - time_flag)
    print(f"Verification time: {verification_time} ms.")