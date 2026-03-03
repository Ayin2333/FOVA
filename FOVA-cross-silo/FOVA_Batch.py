from encryption import encryption,paillier
import random,time
from functools import reduce
import numpy as np
from pympler import asizeof


def do_sum(x1, x2):
    results = []
    for i in range(len(x1)):
        results.append(x1[i] + x2[i])
    return results

def aggregate_gradients(gradient_list):
    results = reduce(do_sum, gradient_list)
    return results


#------------ FOVA ------------#
def Setup(security_parameter):
    pk, sk = paillier.PaillierKeypair.generate_keypair(security_parameter, True)
    return pk, sk

def Encryption(pk, x, common_key, user_id, iteration):
    return encryption.encrypt_matrix_batch(pk, x, True, common_key, iteration, user_id, batch_size=9,bit_width=13,pad_zero=2,r_max=3)
    
def Aggregation(X_list):
    Y = aggregate_gradients(X_list)
    return np.array(Y)

def Verification(sk, Y, og_shape, common_key, iteration, user_number):
    return encryption.verify_matrix_batch(sk, Y, og_shape, common_key, iteration, user_number,batch_size=9,bit_width=13,pad_zero=2,r_max=3)
    


#------------ Demo ------------#
if __name__ == '__main__':
    user_number = 10
    security_parameter = 128
    common_key = random.getrandbits(security_parameter)
    vector_size = 10
    pk, sk = Setup(security_parameter)

    #Generate random values as inputs
    x_list = []
    for _ in range(user_number):
        x = []
        for _ in range(vector_size):
            x.append(random.uniform(-0.5, 0.5))
        x = np.array(x)
        x_list.append(x)

    # Encryption phase
    X_list = []
    shape_list = []
    encryption_time_rec = []
    for user_id in range(0, user_number):
        time_flag = time.time()
        X, shape = Encryption(pk, x_list[user_id], common_key, user_id, 0)
        encryption_time_temp = 1000 * (time.time() - time_flag)
        encryption_time_rec.append(encryption_time_temp)
        X_list.append(X)
        shape_list.append(shape)
        sent_by_client = asizeof.asizeof(X)/1024
    encryption_time = sum(encryption_time_rec) / len(encryption_time_rec)
    print(f"Encryption time: {encryption_time} ms.")
    print(f"Sent by client: {sent_by_client} KB.")


    # Aggregation phase
    recv_by_server = asizeof.asizeof(X_list)/1024
    time_flag = time.time()
    Y = Aggregation(X_list)
    aggregation_time = 1000 * (time.time() - time_flag)
    print(f"Aggregation time: {aggregation_time} ms.")
    sent_by_server = asizeof.asizeof(Y)*user_number/1024
    recv_by_client = asizeof.asizeof(Y)/1024
    print(f"Recv by server: {recv_by_server} KB")
    print(f"Sent by server: {sent_by_server} KB.")
    print(f"Recv by client: {recv_by_client} KB")

    # Verification phase
    time_flag = time.time()
    y = Verification(sk, Y, shape_list[0], common_key, 0, user_number)
    verification_time = 1000 * (time.time() - time_flag)
    print(f"Verification time: {verification_time} ms.")
