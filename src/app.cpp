#include <sys/prctl.h>
#include <iostream>
#include <utility>
#include "app.h"

#include <sodium/core.h>
#include <sodium/utils.h>

#include "encrypt.h"
#include "decrypt.h"

App::App(Args args) : args_(std::move(args)) {
    // disable core dumps
    prctl(PR_SET_DUMPABLE, 0);

    // initialize secure heap
    if(sodium_init() != 0){
        std::cerr << "Failed to initialize libsodium\n";
        throw std::runtime_error("Failed to initialize secure memory!");

    }
}

App::~App(){
    if(args_.password) sodium_free(args_.password);
}

int App::run(){
    if (args_.method == Args::Method::ENCRYPT){

        std::cout << "Encrypting files\n";
        auto e = encrypt(args_);
        e.run();
    } else if (args_.method == Args::Method::DECRYPT){
        std::cout << "Decrypting files\n";
        auto d = decrypt(args_);
        d.run();
    }
    return 0;
}
