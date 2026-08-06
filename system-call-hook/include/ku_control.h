# ifndef __KU_CONTROL_H__
# define __KU_CONTROL_H__


#define HANDLE_UNIQUE 0x778
#define CONTROL_SYSNUM (244)

#define DO_REQUEST(name, args)											\
case request_type_##name: {												\
	args safe = { 0 };													\
	if (copy_from_user(&safe, (void*)safe_data.arguments, sizeof(args))) {		\
		LOGE("copy_from_user failed\n");								\
		break;															\
	}																	\
	status = handle_##name(&safe);										\
	break;																\
}

typedef enum _request_type
{
	request_type_read,
	request_type_write,
	request_type_query,
	request_type_attach,
	request_type_detach
} request_type;

typedef struct _ku_control_package
{
	unsigned long unique;
	request_type type;
	unsigned long arguments;
} ku_control_package, * pku_control_package;


typedef struct _request_write
{
	unsigned long processid;
	unsigned long address;
	unsigned long buffer;
	unsigned long size;
} request_write, * prequest_write;

typedef struct _request_read
{
	unsigned long processid;
	unsigned long address;
	unsigned long buffer;
	unsigned long size;
} request_read, * prequest_read;

typedef struct _mmpte_hardware
{
	unsigned long pte_dirty : 1;
	unsigned long dirty : 1;
	unsigned long unk : 62;
}mmpte_hardware, *pmmpte_hardware;
typedef struct _page_info
{
	unsigned long ptevalue;
	unsigned long ptepfn;
	union {
		mmpte_hardware hard;
		unsigned long value;
	} u;
}page_info, *ppage_info;
typedef struct _request_query
{
	unsigned long processid;
	unsigned long address;
	ppage_info page_info;
} request_query, * prequest_query;

typedef struct _request_attach_detach
{
	unsigned long processid;
	unsigned long address;
	unsigned long mapped_save;
} request_attach, request_detach, *prequest_attach, *prequest_detach;


void initialize_control(void);
void uninitialize_control(void);

int handle_read(prequest_read args);

int handle_write(prequest_write args);

int handle_query(prequest_query args);

int handle_attach(prequest_attach args);
int handle_detach(prequest_detach args);
#endif /* __KU_CONTROL_H__ */
