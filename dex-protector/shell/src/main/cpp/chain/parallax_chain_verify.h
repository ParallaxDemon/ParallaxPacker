#ifndef PARALLAX_CHAIN_VERIFY_H
#define PARALLAX_CHAIN_VERIFY_H

#include <jni.h>

/*
 * Fail-closed cross-layer verification. Called from JNI_OnLoad immediately
 * after read_shell_config() has populated g_shell_config. Any broken link in
 * the DEX/SO chain terminates the process via parallax_crash().
 */
void parallax_verify_chain(JNIEnv *env);

#endif
