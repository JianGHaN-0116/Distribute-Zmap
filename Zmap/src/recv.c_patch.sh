sed -i 's/        zrecv.complete = 1;/        zrecv.complete = 1;\n        recv_cleanup();\n        return EXIT_SUCCESS;/' src/recv.c
