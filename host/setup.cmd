@echo off
rem  On the PC that runs LENS, once: let the other PCs in (Windows' firewall) and run LENS in the background.
rem  A menu; it also checks everything, stops LENS, and takes both back. What it changes, Windows asks your permission for.
call "%~dp0start-lens.cmd" setup %*
