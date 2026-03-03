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
    return encryption.encrypt_matrix_batch_with_preprocess(pk,A,preprocess_r_power_N[user_id][iteration-1],batch_size=9,bit_width=13,pad_zero=2,r_max=3)

def Aggregation(X_list):
    aggregated_ciphertext = aggregate_gradients(X_list)
    return aggregated_ciphertext

def Verification(sk, aggregated_ciphertext, shape, user_number, iteration):
    r_power_N_values_list = []
    for x_id in range(len(aggregated_ciphertext)):
        r_power_N_values = []
        for user_id in range(user_number):
            r_power_N_values.append(preprocess_r_power_N[user_id][iteration-1][x_id])
        r_power_N_values_list.append(r_power_N_values)
    
    return encryption.verify_matrix_batch_with_preprocess(sk, aggregated_ciphertext, shape, r_power_N_values_list, batch_size=9,bit_width=13,pad_zero=2,r_max=3)


#------------ Demo ------------#
if __name__ == '__main__':
    user_number = 10
    security_parameter = 128
    common_key = 196429268551899390636500394405934522391
    vector_size = 10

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
        time_flag = time.time()
        X, shape = Encryption(pk, x_list[user_id], user_id, 1)
        encryption_time = 1000 * (time.time() - time_flag)
        X_list.append(X)
        shape_list.append(shape)
    print(f"Encryption time: {encryption_time} ms.")


    # Aggregation phase
    time_flag = time.time()
    Y = Aggregation(X_list)
    aggregation_time = 1000 * (time.time() - time_flag)
    print(f"Aggregation time: {aggregation_time} ms.")


    # Verification phase
    time_flag = time.time()
    y = Verification(sk, Y, shape_list[0], user_number, 1)
    verification_time = 1000 * (time.time() - time_flag)
    print(f"Verification time: {verification_time} ms.")