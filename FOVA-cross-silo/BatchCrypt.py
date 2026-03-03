from encryption.paillier import PaillierKeypair
import random,time
import numpy as np
from math import gcd
from functools import reduce
from pympler import asizeof
from encryption import encryption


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
    #Generate key pair
    pk, sk = PaillierKeypair.generate_keypair(security_parameter)
    return pk, sk


def Encryption(pk, A):
    return encryption.encrypt_matrix_batch(pk, A, batch_size=9, bit_width=13, pad_zero=2, r_max=3)


def Aggregation(ciphertext_list):
    aggregated_ciphertext = aggregate_gradients(ciphertext_list)
    return aggregated_ciphertext


def Decryption(sk, Y, og_shape):
    return encryption.decrypt_matrix_batch(sk, Y, og_shape, batch_size=9, bit_width=13, pad_zero=2, r_max=3)


#------------ Demo ------------#
if __name__ == '__main__':
    user_number = 10
    security_parameter = 128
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
        X, shape = Encryption(pk, x_list[user_id])
        encryption_time_temp = 1000 * (time.time() - time_flag)
        encryption_time_rec.append(encryption_time_temp)
        X_list.append(X)
        shape_list.append(shape)
        sent_by_client = asizeof.asizeof(X)/1024
    encryption_time = sum(encryption_time_rec) / len(encryption_time_rec)
    print(f"Encryption time: {encryption_time} ms.")
    print(f"client comm. : {sent_by_client} KB.")

    # Aggregation phase
    time_flag = time.time()
    Y = Aggregation(X_list)
    aggregation_time = 1000 * (time.time() - time_flag)
    sent_by_server = asizeof.asizeof(Y)*user_number/1024
    print(f"Aggregation time: {aggregation_time} ms.")
    print(f"server comm. : {sent_by_server} KB.")

    # Decryption phase
    time_flag = time.time()
    y = Decryption(sk, Y, shape_list[0])
    decryption_time = 1000 * (time.time() - time_flag)
    print(f"Decryption time: {decryption_time} ms.")     