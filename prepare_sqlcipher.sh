cd sqlcipher/sqlcipher
BORINGSSL_ROOT="../../boringssl/boringssl"
make distclean || true
export CCACHE_DISABLE=1
export CCACHE=none
export CC=cc
export CXX=c++
export CPPFLAGS="-I$BORINGSSL_ROOT/include"
export LDFLAGS="-L$BORINGSSL_ROOT/build_android_arm64-v8a_fips"    # adjust per ABI
export SQLCIPHER_CFLAGS="-DSQLITE_HAS_CODEC -DSQLCIPHER_CRYPTO_BORINGSSL"
./configure --disable-tcl --with-tempstore=yes CFLAGS="-DSQLITE_HAS_CODEC -DSQLCIPHER_CRYPTO_BORINGSSL" \
LDFLAGS="-L$BORINGSSL_ROOT/build_android_arm64-v8a_fips" 
make sqlite3.c sqlite3.h
rm ../../sqlcipher-android/sqlcipher/src/main/jni/sqlcipher/sqlite3.c
rm ../../sqlcipher-android/sqlcipher/src/main/jni/sqlcipher/sqlite3.h
cp sqlite3.c sqlite3.h ../../sqlcipher-android/sqlcipher/src/main/jni/sqlcipher/
