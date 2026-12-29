// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package network

// The JNI layer supplies NotifyNetworkInfo in the app. The namespace tests run without it.

/*
void NotifyNetworkInfo(const char *json) { (void)json; }
*/
import "C"
